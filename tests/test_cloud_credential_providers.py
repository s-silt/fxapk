"""云 / SaaS 凭据提供方精确上下文注册表与脱敏路由测试（Stage 2）。

覆盖：
1. 7 家受批厂商（aliyun/tencent_cloud/huawei_cloud/qiniu/upyun/rongcloud/agora）精确上下文配置键的合成无效占位符；
2. 通用键名与伪相似键名（api_key/secret/token/password/aws_secret_access_key 等）零误报；
3. 实际 BackendCredentialAnalyzer.analyze() 输出、Evidence/Lead/notes/location 与 digest 投影均仅含固定
   `[REDACTED]` 标记，绝不泄露原始占位符全文、前缀或长度；
4. 命中按受批注册表标签区分候选服务方路由（where_to_request / evidence_to_obtain 七家互异），明确须先核实
   主体与授权，绝不路由至旧版「使用/登录所获凭据」文案；置信度降为 MEDIUM，不硬编码厂商归属
5. 既有 legacy 后端凭据（Basic-Auth / DB DSN / JDBC / AKIA / LTAI）工作流、HIGH 置信度与指导文案保持不变；
6. 只认完整键值语法（JSON 完整键 + 字符串标量且保序处理重复键、TOML 经 tomllib 解析实际字段、
   assets 明文 XML 完整 <string>、整行引号字面量），编译资源（res/values、res/xml、AndroidManifest.xml）
   不扫；同组键保留有上限的确定性脱敏 source_refs（单组引用上限 64 条，按 (source, location, 同位置序号)
   排序取最小者，非不同凭据数）；输入均已扫过而仅单组引用达上限属输出截断，只在该线索标题注明「来源引用已截断」，
   不置全局覆盖键；覆盖标记只置 1 不报遗漏条数；
7. 仅云新增资源读前按声明大小拦截（超单资源上限 / 未知大小 / 超剩余总预算均不读、记覆盖缺口），不扩展 legacy；
   DEX 超字符预算 / 单文本候选上限只置 dex_strings_truncated，资源遗漏只置资源覆盖键，互不污染；
8. 中性 .txt 首个非空行（允许 BOM）为 INI 式 [section] 头时按 INI 实际选项判定，不当 JSON 数组；.json 严格不回退。
9. .ini 与显式 [section] 头 .txt 按 configparser 默认行语法区分实际选项与缩进续行：续行正文不抽取、被续行延展的
   多行值不当完整字面量，重复选项每次出现均保留，缺 section 头或无法识别的行整份放弃；
10. JSON/TOML 超解析器递归深度属实际未扫到的输入：资源记 backend_credential_budget_exhausted、DEX 记
    dex_strings_truncated，与语法畸形（放弃但不置覆盖键）及单组引用输出截断区分；
11. ConfigKeys 受保护云键值缺失 / 空 / 纯空白时不产脱敏候选标记；
12. 打包源码与非配置文档（.js/.mjs/.cjs/.jsx/.ts/.tsx/.yaml/.yml/.html/.htm/.csv）不是云配置输入：不跑整行正则 / 启发式，
    仅云新增路径读前即排除，legacy 照旧；显式 JSON / .properties / .env / INI 配置仍命中；
13. JSON 数值 token 映射为非字符串固定哨兵（不转换、不作候选）：超长整数兄弟节点不致整份放弃或置覆盖键，
    保留严格数值语法校验、NaN/Infinity 拒绝与真实嵌套递归超限覆盖；
14. INI section 名窄语法：含空白等不合窄字符集的 section 名（configparser 接受）刻意整份放弃。
"""

from __future__ import annotations

import pytest

import base64
import json

import fxapk.analyzers.backend_credential as bc_mod
from fxapk.analyzers.backend_credential import (
    STAGE2_INTEGRATION_GAPS,
    BackendCredentialAnalyzer,
    is_cloud_provider_hit_value,
    is_contextual_config_key,
    load_cloud_credential_providers,
    redact_credential_value,
)
from fxapk.analyzers.config_keys import ConfigKeysAnalyzer
from fxapk.core.leads import (
    _apply_default_advice,
    cloud_credential_provider_routing,
    is_redacted_cloud_provider_credential_value,
)
from fxapk.core.models import Confidence, Lead, LeadCategory
from fxapk.core.stage_preservation import dedup_leads
from fxapk.report.digest import _compact_lead
from fxapk.report.letters import build_letters


class _Ctx:
    def __init__(
        self, dex=None, files=None, contents=None, manifest_xml: str = "", sizes=None, platform=None
    ) -> None:
        self._dex = list(dex or [])
        self._files = list(files or [])
        self._contents = dict(contents or {})
        # 可选声明大小覆盖（仅小整数 / None 表示未知）；缺省与静态夹具字节长度一致。
        self._sizes = dict(sizes or {})
        self.reads: list[str] = []
        self.manifest_xml = manifest_xml
        # 缺省不设 platform 属性：覆盖旧上下文按 android 兼容的路径。
        if platform is not None:
            self.platform = platform

    def declared_size(self, path: str):
        if path in self._sizes:
            return self._sizes[path]
        data = self._contents.get(path)
        return None if data is None else len(data)

    def dex_strings(self):
        return list(self._dex)

    def list_files(self):
        return list(self._files)

    def read_file(self, path: str):
        self.reads.append(path)
        return self._contents.get(path)


# 7 家精确厂商上下文配置键的合成无效占位符（长度与前缀各异，用于验证绝不泄露全文、前缀或长度）。
_SYNTHETIC_PROVIDER_CASES: tuple[tuple[str, str, str], ...] = (
    ("aliyun", "aliyun_access_key_secret", "SYNTH_INVALID_ALIYUN_PLACEHOLDER_90123456"),
    ("tencent_cloud", "tencent_secret_key", "SYNTH_INVALID_TENCENT_PLACEHOLDER_7890123456"),
    ("huawei_cloud", "huaweicloud_sdk_sk", "SYNTH_INVALID_HUAWEI_PLACEHOLDER_56789012345678"),
    ("qiniu", "qiniu_kodo_secret_key", "SYNTH_INVALID_QINIU_PLACEHOLDER_3456789012"),
    ("upyun", "upyun_operator_password", "SYNTH_INVALID_UPYUN_PLACEHOLDER_1234567890123"),
    ("rongcloud", "rongcloud_app_secret", "SYNTH_INVALID_RONGCLOUD_PLACEHOLDER_23456789"),
    ("agora", "agora_app_certificate", "SYNTH_INVALID_AGORA_PLACEHOLDER_4567890123456789"),
)


def test_seven_exact_provider_inventory() -> None:
    rules = load_cloud_credential_providers()
    assert [r.provider_id for r in rules] == [
        "aliyun",
        "tencent_cloud",
        "huawei_cloud",
        "qiniu",
        "upyun",
        "rongcloud",
        "agora",
    ]
    for rule in rules:
        assert rule.verification_status == "unverified"
        assert (rule.where_to_request, rule.evidence_to_obtain) == cloud_credential_provider_routing(rule.provider_id)
        assert not rule.where_to_request.startswith("无直接调证对象")
        assert len(rule.evidence_to_obtain) >= 4
        assert all(is_contextual_config_key(k) for k in rule.config_keys)
    # 七家路由互异，且均指向具体云/SaaS 企业受文主体
    assert len({r.label for r in rules}) == 7
    assert len({r.where_to_request for r in rules}) == 7
    assert len({r.evidence_to_obtain for r in rules}) == 7


def test_seven_providers_analyze_output_redaction_and_routing() -> None:
    dex_entries = [
        f'{config_key} = "{placeholder}"'
        for _, config_key, placeholder in _SYNTHETIC_PROVIDER_CASES[:4]
    ]
    xml_entries = "\n".join(
        [
            f'    <string name="{_SYNTHETIC_PROVIDER_CASES[4][1]}" translatable="false">{_SYNTHETIC_PROVIDER_CASES[4][2]}</string>',
            f'    <string tools:ignore="ExtraTranslation" name="{_SYNTHETIC_PROVIDER_CASES[5][1]}">{_SYNTHETIC_PROVIDER_CASES[5][2]}</string>',
        ]
    )
    _, agora_key, agora_placeholder = _SYNTHETIC_PROVIDER_CASES[6]
    json_doc = json.dumps({"rtc": {"region_hint": "synthetic", agora_key: agora_placeholder}})
    xml_doc = f'<?xml version="1.0" encoding="utf-8"?>\n<resources xmlns:tools="http://schemas.android.com/tools">\n{xml_entries}\n</resources>\n'
    ctx = _Ctx(
        dex=dex_entries,
        files=["assets/config/cloud_sdk.xml", "assets/config/cloud_sdk.json"],
        contents={
            "assets/config/cloud_sdk.xml": xml_doc.encode("utf-8"),
            "assets/config/cloud_sdk.json": json_doc.encode("utf-8"),
        },
    )

    result = BackendCredentialAnalyzer().analyze(ctx)
    assert result.meta["backend_credential_count"] == 7
    assert len(result.leads) == 7

    by_value = {lead.value: lead for lead in result.leads}
    serialized_leads = []
    seen_where: set[str] = set()
    seen_evidence: set[tuple[str, ...]] = set()

    for provider_id, config_key, placeholder in _SYNTHETIC_PROVIDER_CASES:
        expected_value = f"{provider_id}:{config_key}={placeholder}"
        expected_redacted = f"{provider_id}:{config_key}=[REDACTED]"
        assert expected_value in by_value
        lead = by_value[expected_value]

        assert is_cloud_provider_hit_value(lead.value)
        assert not is_redacted_cloud_provider_credential_value(lead.value)
        assert lead.category is LeadCategory.BACKEND_CREDENTIAL
        assert lead.confidence is Confidence.MEDIUM
        assert lead.advice == "建议调证"
        assert lead.subject is None

        # 按注册表指明真实云厂商企业受文主体与取证清单；绝不指向「登录/使用所获凭据」
        expected_where, expected_evidence = cloud_credential_provider_routing(provider_id)
        assert lead.where_to_request == expected_where
        assert lead.evidence_to_obtain == list(expected_evidence)
        assert not lead.where_to_request.startswith("无直接调证对象")
        assert "登录" not in lead.where_to_request
        assert all("登录" not in item and "使用" not in item for item in lead.evidence_to_obtain)
        assert "未验证" in (lead.notes or "")
        assert "禁止直接使用" in (lead.notes or "")
        seen_where.add(lead.where_to_request)
        seen_evidence.add(tuple(lead.evidence_to_obtain))

        # 原始值仅留存在 Lead.value；Evidence.snippet/notes/subject/where/evidence 绝不泄露原始值
        meta_blob = json.dumps(
            {
                "subject": lead.subject,
                "where_to_request": lead.where_to_request,
                "evidence_to_obtain": list(lead.evidence_to_obtain),
                "notes": lead.notes,
            },
            ensure_ascii=False,
        )
        assert placeholder not in meta_blob
        assert placeholder[:6] not in meta_blob
        assert placeholder[-6:] not in meta_blob
        assert lead.source_refs
        assert all(ev.snippet.startswith("[REDACTED]") and placeholder not in ev.snippet for ev in lead.source_refs)

        lead_dict = {
            "category": lead.category.value,
            "value": lead.value,
            "subject": lead.subject,
            "advice": lead.advice,
            "confidence": lead.confidence.value,
            "where_to_request": lead.where_to_request,
            "evidence_to_obtain": list(lead.evidence_to_obtain),
            "notes": lead.notes,
            "source_refs": [
                {"source": ev.source, "location": ev.location, "snippet": ev.snippet, "scope": "case_evidence"}
                for ev in lead.source_refs
            ],
        }
        serialized_leads.append(lead_dict)
        compact_unredacted = _compact_lead(lead_dict, redact=False, pii_flag=[False])
        compact_redacted = _compact_lead(lead_dict, redact=True, pii_flag=[False])

        assert compact_unredacted["value"] == expected_value
        assert compact_redacted["where_to_request"] == expected_where
        assert compact_redacted["confidence"] == Confidence.MEDIUM.value
        # 默认 digest (redact=True) 固定脱敏为 provider:key=[REDACTED]，零前缀/后缀/长度泄露
        assert compact_redacted["value"] == expected_redacted
        redacted_blob = json.dumps(compact_redacted, ensure_ascii=False)
        assert placeholder not in redacted_blob
        assert placeholder[:6] not in redacted_blob
        assert placeholder[-6:] not in redacted_blob
        assert str(len(placeholder)) not in redacted_blob

    # 七家实际输出路由互异
    assert len(seen_where) == 7
    assert len(seen_evidence) == 7

    # 原始云凭据线索可生成 7 份真实受文云厂商协查文书
    generated = build_letters({"leads": serialized_leads})
    assert len(generated) == 7
    assert {item["recipient"] for item in generated} == seen_where

    # 兼容旧版报告：字面 =[REDACTED] 占位标记仍被拦截不生成协查函
    legacy_redacted = [
        dict(item, value=f"{item['value'].split('=', 1)[0]}=[REDACTED]")
        for item in serialized_leads
    ]
    assert build_letters({"leads": legacy_redacted}) == []


def test_generic_lookalikes_and_non_credentials_do_not_match() -> None:
    lookalikes = [
        'api_key = "SYNTH_GENERIC_LOOKALIKE_VALUE_1234567890"',
        'secret_key = "SYNTH_GENERIC_LOOKALIKE_VALUE_1234567890"',
        'access_token = "SYNTH_GENERIC_LOOKALIKE_VALUE_1234567890"',
        'password = "SYNTH_GENERIC_LOOKALIKE_VALUE_1234567890"',
        'app_secret = "SYNTH_GENERIC_LOOKALIKE_VALUE_1234567890"',
        'aws_secret_access_key = "SYNTH_GENERIC_LOOKALIKE_VALUE_1234567890"',
        'aliyun_unknown_custom_field = "SYNTH_GENERIC_LOOKALIKE_VALUE_1234567890"',
        'tencent_secret_key = "${ENV_PLACEHOLDER_VALUE_123456}"',
        'qiniu_secret_key = "{{TEMPLATE_PLACEHOLDER_123456}}"',
        'agora_app_certificate = "short_val"',
        '<string name="client_secret">SYNTH_GENERIC_XML_LOOKALIKE_1234567890</string>',
        # 带命名空间/多词的引号键、后缀扩展键、属性读写、表达式、非字面量、非法引号值的合法前缀
        '"sdk.aliyun_access_key_secret": "SYNTH_GENERIC_LOOKALIKE_VALUE_1234567890"',
        '"my aliyun_access_key_secret": "SYNTH_GENERIC_LOOKALIKE_VALUE_1234567890"',
        'aliyun_access_key_secret_backup = "SYNTH_GENERIC_LOOKALIKE_VALUE_1234567890"',
        'secret = config.aliyun_access_key_secret',
        'cfg.aliyun_access_key_secret = "SYNTH_GENERIC_LOOKALIKE_VALUE_1234567890"',
        'aliyun_access_key_secret = "SYNTH_GENERIC_LOOKALIKE_VALUE_1234567890" + suffix',
        'aliyun_access_key_secret == "SYNTH_GENERIC_LOOKALIKE_VALUE_1234567890"',
        'aliyun_access_key_secret = loadSecretFromKeystore()',
        'aliyun_access_key_secret = "SYNTH_GENERIC_LOOKALIKE_VALUE_1234567890$!"',
        "aliyun_access_key_secret = \"SYNTH_GENERIC_LOOKALIKE_VALUE_1234567890'",
    ]
    xml_lookalikes = "\n".join(
        [
            '<string name="sdk.agora_app_certificate">SYNTH_GENERIC_LOOKALIKE_VALUE_1234567890</string>',
            '<string name="agora_app_certificate">SYNTH_GENERIC_LOOKALIKE_VALUE_1234567890$!</string>',
            '<!-- <string name="agora_app_certificate">SYNTH_GENERIC_LOOKALIKE_VALUE_1234567890</string> -->',
            '<string name="agora_app_certificate"><span>SYNTH_GENERIC_LOOKALIKE_VALUE_1234567890</span></string>',
        ]
    )
    broken_xml = "<string name=\"agora_app_certificate'>SYNTH_GENERIC_LOOKALIKE_VALUE_1234567890</string>"
    # AndroidManifest.xml 由 config_keys 扫描，不进入 backend_credential 资源扫描
    compiled = '<string name="upyun_secret_key">SYNTH_GENERIC_LOOKALIKE_VALUE_1234567890</string>'
    contents = {
        "assets/config/lookalike.txt": "\n".join(lookalikes),
        "assets/config/lookalike.xml": f"<resources>\n{xml_lookalikes}\n</resources>",
        "assets/config/broken.xml": f"<resources>\n{broken_xml}\n</resources>",
        # 畸形 JSON 不回退正则；非字符串标量 / 数组不是字符串标量值
        "assets/config/broken.json": '{"qiniu_secret_key": "SYNTH_GENERIC_LOOKALIKE_VALUE_1234567890", ',
        "assets/config/nonscalar.json": json.dumps(
            {
                "qiniu_secret_key": 42,
                "upyun_secret_key": ["SYNTH_GENERIC_LOOKALIKE_VALUE_1234567890"],
            }
        ),
        "AndroidManifest.xml": compiled,
    }
    ctx = _Ctx(
        dex=lookalikes,
        files=list(contents),
        contents={path: text.encode("utf-8") for path, text in contents.items()},
    )
    result = BackendCredentialAnalyzer().analyze(ctx)
    assert result.leads == []
    assert result.meta["backend_credential_count"] == 0


def test_grouped_cloud_key_keeps_every_source_occurrence_across_reanalysis() -> None:
    raw_values = (
        "SYNTH_INVALID_QINIU_FILE_A_PLACEHOLDER_A",
        "SYNTH_INVALID_QINIU_FILE_B_PLACEHOLDER_B",
        "SYNTH_INVALID_QINIU_FILE_B_PLACEHOLDER_C",
    )
    # 同一键名下不同原始值各自成条（不塌缩）
    distinct_contents = {
        "assets/a/cloud.json": json.dumps({"qiniu_secret_key": raw_values[0]}).encode("utf-8"),
        "assets/b/cloud.json": json.dumps(
            {"primary": {"qiniu_secret_key": raw_values[1]}, "backup": {"qiniu_secret_key": raw_values[2]}}
        ).encode("utf-8"),
    }
    distinct_res = BackendCredentialAnalyzer().analyze(
        _Ctx(files=sorted(distinct_contents, reverse=True), contents=distinct_contents)
    )
    assert distinct_res.meta["backend_credential_count"] == 3
    assert {lead.value for lead in distinct_res.leads} == {
        f"qiniu:qiniu_secret_key={raw}" for raw in raw_values
    }

    # 同一原始值跨文件/同文件多次出现时按 (provider, key, raw_val) 聚合，source_refs 确定且复分析幂等
    same_val = raw_values[0]
    same_contents = {
        "assets/a/cloud.json": json.dumps({"qiniu_secret_key": same_val}).encode("utf-8"),
        "assets/b/cloud.json": json.dumps(
            {"primary": {"qiniu_secret_key": same_val}, "backup": {"qiniu_secret_key": same_val}}
        ).encode("utf-8"),
    }
    hit_val = f"qiniu:qiniu_secret_key={same_val}"
    expected_refs = [
        ("resource", "assets/a/cloud.json", "[REDACTED] #1"),
        ("resource", "assets/b/cloud.json", "[REDACTED] #1"),
        ("resource", "assets/b/cloud.json", "[REDACTED] #2"),
    ]

    def refs(lead: Lead) -> list[tuple[str, str, str]]:
        return [(ev.source, ev.location, ev.snippet) for ev in lead.source_refs]

    first = BackendCredentialAnalyzer().analyze(_Ctx(files=sorted(same_contents, reverse=True), contents=same_contents))
    assert first.meta["backend_credential_count"] == 1
    assert [lead.value for lead in first.leads] == [hit_val]
    assert refs(first.leads[0]) == expected_refs
    assert same_val not in first.leads[0].notes

    second = BackendCredentialAnalyzer().analyze(_Ctx(files=sorted(same_contents), contents=same_contents))
    assert refs(second.leads[0]) == expected_refs
    merged = dedup_leads(first.leads + second.leads)
    assert len(merged) == 1
    assert refs(merged[0]) == expected_refs


def test_legacy_backend_credential_workflow_unaffected() -> None:
    basic_line = "Authorization: Basic " + base64.b64encode(b"admin:LegacyPass123").decode("ascii")
    cloud_line = 'aliyun_oss_access_key_secret: "SYNTH_ALIYUN_OSS_INVALID_PLACEHOLDER_889900"'
    ctx = _Ctx(dex=[basic_line, cloud_line])

    leads = BackendCredentialAnalyzer().analyze(ctx).leads
    assert len(leads) == 2
    by_val = {lead.value: lead for lead in leads}

    legacy_lead = by_val["Basic admin:LegacyPass123"]
    cloud_lead = by_val["aliyun:aliyun_oss_access_key_secret=SYNTH_ALIYUN_OSS_INVALID_PLACEHOLDER_889900"]

    assert legacy_lead.confidence is Confidence.HIGH
    assert legacy_lead.advice == "建议调证"
    assert "依法登录取证" in (legacy_lead.where_to_request or "")
    assert any("依法登录后台" in item for item in legacy_lead.evidence_to_obtain)
    assert (legacy_lead.notes or "").startswith("高敏：硬编码后端/管理凭据")

    aliyun_label = next(r.label for r in load_cloud_credential_providers() if r.provider_id == "aliyun")
    expected_where, expected_evidence = cloud_credential_provider_routing(aliyun_label)
    assert cloud_lead.confidence is Confidence.MEDIUM
    assert cloud_lead.where_to_request == expected_where
    assert cloud_lead.evidence_to_obtain == list(expected_evidence)
    assert legacy_lead.where_to_request != cloud_lead.where_to_request


def test_leads_default_guidance_fallback_for_cloud_provider_hit() -> None:
    lead = Lead(
        category=LeadCategory.BACKEND_CREDENTIAL,
        value="qiniu:qiniu_secret_key=[REDACTED]",
        where_to_request=None,
        evidence_to_obtain=[],
        advice="",
    )
    _apply_default_advice([lead])
    assert lead.advice == "建议调证"
    expected_where, expected_evidence = cloud_credential_provider_routing("qiniu")
    assert lead.where_to_request == expected_where
    assert lead.evidence_to_obtain == list(expected_evidence)
    assert redact_credential_value("ANY_RAW_SECRET_VALUE") == "[REDACTED]"
    assert "config_keys_cross_analyzer_dedup" in STAGE2_INTEGRATION_GAPS


def test_cloud_dex_char_budget_skip_sets_truncated_and_preserves_legacy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    positive_dex = 'qiniu_secret_key = "SYNTH_INVALID_QINIU_SHORT_123456"'
    monkeypatch.setattr(bc_mod, "_MAX_CLOUD_SCAN_CHARS", len(positive_dex))

    # 恰好等于上限：仍扫描并命中，不置截断
    boundary_result = BackendCredentialAnalyzer().analyze(_Ctx(dex=[positive_dex]))
    assert "dex_strings_truncated" not in boundary_result.meta
    assert [lead.value for lead in boundary_result.leads] == [
        "qiniu:qiniu_secret_key=SYNTH_INVALID_QINIU_SHORT_123456"
    ]

    # 超过上限：跳过云扫描、置截断，传统凭据不受影响
    basic_raw = "Authorization: Basic " + base64.b64encode(b"admin:LegacyPass123").decode("ascii")
    long_dex = positive_dex + "\n" + basic_raw
    assert len(long_dex) > len(positive_dex)
    result = BackendCredentialAnalyzer().analyze(_Ctx(dex=[long_dex]))
    assert result.meta.get("dex_strings_truncated") is True
    assert [lead.value for lead in result.leads] == ["Basic admin:LegacyPass123"]


def test_same_provider_distinct_keys_distinguishable_after_protected_projection() -> None:
    raw_a = "SYNTH_INVALID_ALIYUN_KEY_A_PLACEHOLDER_111111"
    raw_b = "SYNTH_INVALID_ALIYUN_KEY_B_PLACEHOLDER_2222222222"
    ctx = _Ctx(
        dex=[
            f'aliyun_access_key_secret = "{raw_a}"',
            f'aliyun_oss_access_key_secret = "{raw_b}"',
        ]
    )
    result = BackendCredentialAnalyzer().analyze(ctx)
    assert len(result.leads) == 2
    projected = []
    for lead in result.leads:
        lead_dict = {
            "category": lead.category.value,
            "value": lead.value,
            "subject": lead.subject,
            "advice": lead.advice,
            "confidence": lead.confidence.value,
            "where_to_request": lead.where_to_request,
            "evidence_to_obtain": list(lead.evidence_to_obtain),
            "notes": lead.notes,
            "source_refs": [
                {"source": ev.source, "location": ev.location, "snippet": ev.snippet}
                for ev in lead.source_refs
            ],
        }
        projected.append(_compact_lead(lead_dict, redact=True, pii_flag=[False]))

    # 默认 digest value 脱敏保持一致（同长度前缀后缀落入同一掩码），但受保护的 notes 保留精确注册表键名以供区分跟进
    assert projected[0]["value"] != result.leads[0].value
    assert projected[1]["value"] != result.leads[1].value
    assert projected[0]["notes"] != projected[1]["notes"]
    assert "aliyun_access_key_secret" in str(projected[0]["notes"])
    assert "aliyun_oss_access_key_secret" in str(projected[1]["notes"])
    blob = json.dumps(projected, ensure_ascii=False)
    for raw in (raw_a, raw_b):
        assert raw not in blob
        assert raw[:6] not in blob
        assert raw[-6:] not in blob
        assert str(len(raw)) not in blob


def test_cross_analyzer_decoded_manifest_and_plaintext_assets_end_to_end() -> None:
    cloud_manifest_raw = "SYNTH_INVALID_TENCENT_MANIFEST_SECRET_88888888"
    cloud_asset_raw = "SYNTH_INVALID_ALIYUN_ASSET_SECRET_9999999999"
    legacy_push_val = "DVRqpR8NztAJAfq8f4dbv3"
    manifest_xml = (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.synth">\n'
        "  <application>\n"
        f'    <meta-data android:name="tencent_secret_key" android:value="{cloud_manifest_raw}"/>\n'
        f'    <meta-data android:name="GETUI_APPID" android:value="{legacy_push_val}"/>\n'
        "  </application>\n"
        "</manifest>\n"
    )
    asset_xml = (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        "<resources>\n"
        f'  <string name="aliyun_access_key_secret" translatable="false">{cloud_asset_raw}</string>\n'
        "</resources>\n"
    )
    ctx = _Ctx(
        manifest_xml=manifest_xml,
        files=["assets/config/cloud_sdk.xml"],
        contents={"assets/config/cloud_sdk.xml": asset_xml.encode("utf-8")},
    )

    ck_res = ConfigKeysAnalyzer().analyze(ctx)
    bc_res = BackendCredentialAnalyzer().analyze(ctx)

    # 受保护云密钥允许产出 secret Finding，但标题仅含键名、不含原始密钥值
    assert len(ck_res.findings) == 1
    assert "tencent_secret_key" in ck_res.findings[0].title
    assert cloud_manifest_raw not in ck_res.findings[0].title
    assert bc_res.findings == []

    combined_leads = ck_res.leads + bc_res.leads
    by_val = {lead.value: lead for lead in combined_leads}
    assert set(by_val) == {
        f"tencent_secret_key={cloud_manifest_raw}",
        f"GETUI_APPID={legacy_push_val}",
        f"aliyun:aliyun_access_key_secret={cloud_asset_raw}",
    }
    # 无关传统配置键保持既有建议调证与厂商归属
    legacy_lead = by_val[f"GETUI_APPID={legacy_push_val}"]
    assert legacy_lead.category is LeadCategory.CONFIG_KEY
    assert legacy_lead.advice == "建议调证"
    assert legacy_lead.confidence is Confidence.HIGH
    assert "个推" in (legacy_lead.subject or "")

    serialized_leads = []
    compact_leads = []
    for lead in combined_leads:
        lead_dict = {
            "category": lead.category.value,
            "value": lead.value,
            "subject": lead.subject,
            "advice": lead.advice,
            "confidence": lead.confidence.value,
            "where_to_request": lead.where_to_request,
            "evidence_to_obtain": list(lead.evidence_to_obtain),
            "notes": lead.notes,
            "source_refs": [
                {"source": ev.source, "location": ev.location, "snippet": ev.snippet, "scope": "case_evidence"}
                for ev in lead.source_refs
            ],
        }
        serialized_leads.append(lead_dict)
        compact_leads.append(_compact_lead(lead_dict, redact=True, pii_flag=[False]))

    letters = build_letters({"leads": serialized_leads})
    # 三条原始凭据/配置线索均具备受文主体与直接证据，均可生成协查函草稿
    assert len(letters) == 3
    assert {item["target"] for item in letters} == set(by_val)

    # 默认 digest (redact=True) 彻底脱敏两条云密钥，同时保留非高敏 GETUI_APPID 可读
    compact_vals = {item["value"] for item in compact_leads}
    assert compact_vals == {
        "tencent_secret_key=[REDACTED]",
        f"GETUI_APPID={legacy_push_val}",
        "aliyun:aliyun_access_key_secret=[REDACTED]",
    }
    digest_blob = json.dumps(compact_leads, ensure_ascii=False)
    for secret in (cloud_manifest_raw, cloud_asset_raw):
        assert secret not in digest_blob
        assert secret[:6] not in digest_blob
        assert secret[-6:] not in digest_blob
        assert str(len(secret)) not in digest_blob


def test_extension_first_routing_and_json_malformed_nonfallback() -> None:
    toml_val = "SYNTH_INVALID_TOML_SECTION_VALUE_1111"
    ini_val = "SYNTH_INVALID_INI_SECTION_VALUE_22222"
    unknown_val = "SYNTH_INVALID_UNKNOWN_JSON_VALUE_3333"
    dex_json_val = "SYNTH_INVALID_DEX_JSON_VALUE_44444444"
    contents = {
        # 以 [section] 开头且以 [footer] 结尾：.toml 走 tomllib，.ini 走 INI 实际选项判定，绝不误判为 JSON
        "assets/config/cloud.toml": f'[cloud]\nqiniu_secret_key = "{toml_val}"\n[footer]',
        "assets/config/cloud.ini": f'[cloud]\nupyun_secret_key = "{ini_val}"\n[footer]',
        # 未知扩展名资源与 DEX 片段走内容形态启发式
        "assets/config/cloud_unknown": json.dumps({"rongcloud_app_secret": unknown_val}),
        # .json 畸形内容绝不回退正则，即便内部含合法整行 KV
        "assets/config/malformed_kv.json": 'aliyun_access_key_secret = "SYNTH_INVALID_JSON_KV_FALLBACK_5555"',
        "assets/config/malformed_trunc.json": '{"tencent_secret_key": "SYNTH_INVALID_JSON_TRUNC_666666", ',
    }
    ctx = _Ctx(
        dex=[json.dumps({"huaweicloud_sdk_sk": dex_json_val})],
        files=list(contents),
        contents={p: t.encode("utf-8") for p, t in contents.items()},
    )
    result = BackendCredentialAnalyzer().analyze(ctx)
    assert {lead.value for lead in result.leads} == {
        f"qiniu:qiniu_secret_key={toml_val}",
        f"upyun:upyun_secret_key={ini_val}",
        f"rongcloud:rongcloud_app_secret={unknown_val}",
        f"huawei_cloud:huaweicloud_sdk_sk={dex_json_val}",
    }
    notes_blob = json.dumps([lead.notes for lead in result.leads], ensure_ascii=False)
    for secret in (toml_val, ini_val, unknown_val, dex_json_val):
        assert secret not in notes_blob


def test_json_single_leading_utf8_bom_only() -> None:
    single_bom_val = "SYNTH_INVALID_SINGLE_BOM_JSON_1234567"
    double_bom_val = "SYNTH_INVALID_DOUBLE_BOM_JSON_7654321"
    contents = {
        "assets/config/bom_single.json": (
            b"\xef\xbb\xbf" + json.dumps({"qiniu_secret_key": single_bom_val}).encode("utf-8")
        ),
        "assets/config/bom_double.json": (
            b"\xef\xbb\xbf\xef\xbb\xbf" + json.dumps({"upyun_secret_key": double_bom_val}).encode("utf-8")
        ),
    }
    ctx = _Ctx(files=list(contents), contents=contents)
    result = BackendCredentialAnalyzer().analyze(ctx)
    assert [lead.value for lead in result.leads] == [f"qiniu:qiniu_secret_key={single_bom_val}"]
    assert [(r.source, r.location) for r in result.leads[0].source_refs] == [
        ("resource", "assets/config/bom_single.json")
    ]


def test_res_raw_qualified_directory_boundary() -> None:
    zh_val = "SYNTH_INVALID_RAW_ZH_VALUE_111111111"
    bcp47_val = "SYNTH_INVALID_RAW_BCP47_VALUE_222222"
    extless_val = "SYNTH_INVALID_RAW_EXTLESS_VALUE_3333"
    zh_strings_val = "SYNTH_INVALID_VALUES_LOCALE_999999"
    rejected_xml = '<resources><string name="agora_app_certificate">SYNTH_INVALID_REJECTED_BOUNDARY_99</string></resources>'
    valid_locale_xml = f'<resources><string name="agora_app_certificate">{zh_strings_val}</string></resources>'
    rejected_json = json.dumps({"tencent_secret_key": "SYNTH_INVALID_REJECTED_RAW_BOUNDARY"})
    contents = {
        "res/raw-zh-rCN/cloud.json": json.dumps({"qiniu_secret_key": zh_val}),
        "res/raw-b+zh+Hans+CN/cloud.toml": f'[cloud]\nupyun_secret_key = "{bcp47_val}"\n[end]',
        "res/raw-v24/cloud_cfg": json.dumps({"rongcloud_app_secret": extless_val}),
        # 合法 res/values-<locale>/strings.xml 现在纳入云凭据扫描
        "res/values-zh-rCN/strings.xml": valid_locale_xml,
        # 越界/非法 raw 限定符形态与非 ARSC 格式的伪造 resources.arsc 一律排除
        "res/raw-/cloud.json": rejected_json,
        "res/raw_backup/cloud.json": rejected_json,
        "res/raw-zh/../values/strings.xml": rejected_xml,
        "resources.arsc": rejected_json,
    }
    ctx = _Ctx(
        files=list(contents),
        contents={p: t.encode("utf-8") for p, t in contents.items()},
    )
    result = BackendCredentialAnalyzer().analyze(ctx)
    assert {lead.value for lead in result.leads} == {
        f"qiniu:qiniu_secret_key={zh_val}",
        f"upyun:upyun_secret_key={bcp47_val}",
        f"rongcloud:rongcloud_app_secret={extless_val}",
        f"agora:agora_app_certificate={zh_strings_val}",
    }


def test_xml_ascii_edge_whitespace_strip_and_json_no_trim() -> None:
    xml_val = "SYNTH_INVALID_XML_ASCII_STRIP_123456"
    contents = {
        "assets/config/formatted.xml": (
            f'<resources><string name="aliyun_access_key_secret">\n  \t{xml_val}\r\n  </string></resources>'
        ),
        # 非 ASCII 空白（NBSP）在 XML 中不裁剪；JSON 字符串标量绝不裁剪两端空白
        "assets/config/nbsp.xml": (
            '<resources><string name="tencent_secret_key">\u00a0SYNTH_INVALID_XML_NBSP_12345678\u00a0</string></resources>'
        ),
        "assets/config/padded.json": json.dumps({"agora_app_certificate": "  SYNTH_INVALID_JSON_PADDED_123456  "}),
    }
    ctx = _Ctx(
        files=list(contents),
        contents={p: t.encode("utf-8") for p, t in contents.items()},
    )
    result = BackendCredentialAnalyzer().analyze(ctx)
    assert [lead.value for lead in result.leads] == [f"aliyun:aliyun_access_key_secret={xml_val}"]


def test_structured_json_and_xml_escaped_keys_detected_after_decode() -> None:
    json_val = "SYNTH_INVALID_ESCAPED_JSON_KEY_12345"
    xml_val = "SYNTH_INVALID_ESCAPED_XML_KEY_678901"
    contents = {
        # 原始文本不含未转义拼写 qiniu_secret_key / agora_app_certificate
        "assets/config/escaped.json": '{"\\u0071iniu_secret_key": "' + json_val + '"}',
        "assets/config/escaped.xml": (
            f'<resources><string name="&#x61;gora_app_certificate">{xml_val}</string></resources>'
        ),
    }
    assert "qiniu_secret_key" not in contents["assets/config/escaped.json"]
    assert "agora_app_certificate" not in contents["assets/config/escaped.xml"]
    ctx = _Ctx(
        files=list(contents),
        contents={p: t.encode("utf-8") for p, t in contents.items()},
    )
    result = BackendCredentialAnalyzer().analyze(ctx)
    assert {lead.value for lead in result.leads} == {
        f"qiniu:qiniu_secret_key={json_val}",
        f"agora:agora_app_certificate={xml_val}",
    }


def test_invalid_literals_do_not_consume_candidate_cap_and_overflow_flags_budget(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(bc_mod, "_MAX_CLOUD_CANDIDATES_PER_TEXT", 1)
    valid = "SYNTH_INVALID_CAP_VALID_VALUE_123456"
    early_invalid = {
        "assets/cap/early.json": json.dumps(
            {"a": {"qiniu_secret_key": "true"}, "b": {"qiniu_secret_key": "short"}, "c": {"upyun_secret_key": valid}}
        ),
        "assets/cap/early.xml": (
            '<resources><string name="agora_app_certificate">null</string>'
            f'<string name="agora_app_certificate">{valid}</string></resources>'
        ),
        "assets/cap/early.txt": f'tencent_secret_key = "false"\ntencent_secret_key = "{valid}"',
    }
    ctx = _Ctx(files=list(early_invalid), contents={p: t.encode("utf-8") for p, t in early_invalid.items()})
    result = BackendCredentialAnalyzer().analyze(ctx)
    # 早期无效值不占上限，后续有效值不被遮蔽；恰好等于上限不误报截断
    assert {lead.value for lead in result.leads} == {
        f"upyun:upyun_secret_key={valid}",
        f"agora:agora_app_certificate={valid}",
        f"tencent_cloud:tencent_secret_key={valid}",
    }
    assert "backend_credential_budget_exhausted" not in result.meta

    overflow = {"assets/cap/two.txt": f'tencent_secret_key = "{valid}"\ntencent_secret_key = "{valid}"'}
    over = BackendCredentialAnalyzer().analyze(
        _Ctx(files=list(overflow), contents={p: t.encode("utf-8") for p, t in overflow.items()})
    )
    assert over.meta["backend_credential_budget_exhausted"] == 1
    assert [len(lead.source_refs) for lead in over.leads] == [1]


def test_json_node_cap_boundary_and_exhaustion(monkeypatch: pytest.MonkeyPatch) -> None:
    valid = "SYNTH_INVALID_NODE_CAP_VALUE_1234567"
    doc = json.dumps({"outer": {"qiniu_secret_key": valid}}).encode("utf-8")
    ctx = _Ctx(files=["assets/n.json"], contents={"assets/n.json": doc})
    monkeypatch.setattr(bc_mod, "_MAX_CLOUD_JSON_NODES", 2)
    exact = BackendCredentialAnalyzer().analyze(ctx)
    assert [lead.value for lead in exact.leads] == [f"qiniu:qiniu_secret_key={valid}"]
    assert "backend_credential_budget_exhausted" not in exact.meta
    monkeypatch.setattr(bc_mod, "_MAX_CLOUD_JSON_NODES", 1)
    short = BackendCredentialAnalyzer().analyze(ctx)
    assert short.leads == []
    assert short.meta["backend_credential_budget_exhausted"] == 1


def test_capped_refs_deterministic_across_member_order(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(bc_mod, "_MAX_CLOUD_REFS_PER_HIT", 2)
    shared_val = "SYNTH_INVALID_REFCAP_SHARED_00000"
    contents = {
        "assets/z/cloud.json": json.dumps({"qiniu_secret_key": shared_val}),
        "assets/a/cloud.json": json.dumps(
            {"x": {"qiniu_secret_key": shared_val}, "y": {"qiniu_secret_key": shared_val}}
        ),
        "assets/m/cloud.json": json.dumps({"qiniu_secret_key": shared_val}),
    }
    data = {p: t.encode("utf-8") for p, t in contents.items()}
    hit = f"qiniu:qiniu_secret_key={shared_val}"
    expected = [
        ("resource", "assets/a/cloud.json", "[REDACTED] #1"),
        ("resource", "assets/a/cloud.json", "[REDACTED] #2"),
    ]
    for order in (sorted(contents), sorted(contents, reverse=True)):
        result = BackendCredentialAnalyzer().analyze(_Ctx(files=order, contents=data))
        assert [lead.value for lead in result.leads] == [hit]
        assert [(e.source, e.location, e.snippet) for e in result.leads[0].source_refs] == expected
        assert "backend_credential_budget_exhausted" not in result.meta
        assert "来源引用已截断：仅列确定性排序最小的 2 条" in result.leads[0].notes
        assert shared_val not in result.leads[0].notes


def test_cloud_only_resources_after_legacy_budget_without_legacy_leak(monkeypatch: pytest.MonkeyPatch) -> None:
    legacy_basic = "Authorization: Basic " + base64.b64encode(b"admin:LegacyPass123").decode("ascii")
    leak_basic = "Authorization: Basic " + base64.b64encode(b"root:QxzwvKkpp8812").decode("ascii")
    cloud_val = "SYNTH_INVALID_CLOUD_ONLY_RAW_VALUE_77"
    contents = {
        # 列举在前，但仅云资源必须排在既有 legacy 资源之后、只吃剩余预算
        "res/raw-v24/extra_cfg": f'qiniu_secret_key = "{cloud_val}"\n{leak_basic}',
        "assets/legacy.txt": legacy_basic,
    }
    data = {p: t.encode("utf-8") for p, t in contents.items()}
    full = BackendCredentialAnalyzer().analyze(_Ctx(files=list(contents), contents=data))
    assert {lead.value for lead in full.leads} == {
        "Basic admin:LegacyPass123",
        f"qiniu:qiniu_secret_key={cloud_val}",
    }
    assert "backend_credential_budget_exhausted" not in full.meta

    monkeypatch.setattr(bc_mod, "_MAX_TOTAL_RESOURCE_BYTES", len(data["assets/legacy.txt"]))
    capped = BackendCredentialAnalyzer().analyze(_Ctx(files=list(contents), contents=data))
    assert [lead.value for lead in capped.leads] == ["Basic admin:LegacyPass123"]
    assert capped.meta["backend_credential_budget_exhausted"] == 1


def test_cloud_only_pre_read_gate_skips_without_reading(monkeypatch: pytest.MonkeyPatch) -> None:
    legacy_basic = "Authorization: Basic " + base64.b64encode(b"admin:LegacyPass123").decode("ascii")
    leak_basic = "Authorization: Basic " + base64.b64encode(b"root:QxzwvKkpp8812").decode("ascii")
    valid = "SYNTH_INVALID_CAP_VALID_VALUE_123456"
    contents = {
        "assets/legacy.txt": legacy_basic,
        "res/raw-v24/ok_cfg": f'qiniu_secret_key = "{valid}"\n{leak_basic}',
        "res/raw-v24/big_cfg": f'upyun_secret_key = "{valid}"',
        "res/raw-v24/unk_cfg": f'agora_app_certificate = "{valid}"',
        "res/raw-v24/rem_cfg": f'tencent_secret_key = "{valid}"',
    }
    data = {p: t.encode("utf-8") for p, t in contents.items()}
    used = len(data["assets/legacy.txt"]) + len(data["res/raw-v24/ok_cfg"])
    monkeypatch.setattr(bc_mod, "_MAX_RESOURCE_BYTES", 200)
    monkeypatch.setattr(bc_mod, "_MAX_TOTAL_RESOURCE_BYTES", used + 1)
    # 仅模拟小声明长度，夹具本身不含超大数据
    ctx = _Ctx(files=list(contents), contents=data, sizes={"res/raw-v24/big_cfg": 201, "res/raw-v24/unk_cfg": None})
    result = BackendCredentialAnalyzer().analyze(ctx)
    assert ctx.reads == ["assets/legacy.txt", "res/raw-v24/ok_cfg"]
    assert {lead.value for lead in result.leads} == {
        "Basic admin:LegacyPass123",
        f"qiniu:qiniu_secret_key={valid}",
    }
    assert result.meta["backend_credential_oversize_skipped"] == 1
    assert result.meta["backend_credential_read_failed"] == 1
    assert result.meta["backend_credential_budget_exhausted"] == 1
    assert "dex_strings_truncated" not in result.meta


def test_dex_and_resource_cap_coverage_do_not_cross_taint(monkeypatch: pytest.MonkeyPatch) -> None:
    assert bc_mod._MAX_CLOUD_REFS_PER_HIT == 64
    dex_line = 'qiniu_secret_key = "SYNTH_INVALID_QINIU_SHORT_123456"'
    valid = "SYNTH_INVALID_CAP_VALID_VALUE_123456"
    res = {"assets/one.txt": f'tencent_secret_key = "{valid}"'.encode("utf-8")}

    monkeypatch.setattr(bc_mod, "_MAX_CLOUD_REFS_PER_HIT", 1)
    dex_ref = BackendCredentialAnalyzer().analyze(_Ctx(dex=[dex_line, dex_line], files=list(res), contents=res))
    # 两条 DEX 串都已扫过，仅单组引用达上限：输出截断，不是 DEX / 资源覆盖缺口
    assert "dex_strings_truncated" not in dex_ref.meta
    assert "backend_credential_budget_exhausted" not in dex_ref.meta
    assert {lead.value: "来源引用已截断" in lead.notes for lead in dex_ref.leads} == {
        "qiniu:qiniu_secret_key=SYNTH_INVALID_QINIU_SHORT_123456": True,
        f"tencent_cloud:tencent_secret_key={valid}": False,
    }

    monkeypatch.setattr(bc_mod, "_MAX_CLOUD_REFS_PER_HIT", 64)
    monkeypatch.setattr(bc_mod, "_MAX_CLOUD_CANDIDATES_PER_TEXT", 1)
    dex_cand = BackendCredentialAnalyzer().analyze(
        _Ctx(dex=[dex_line + "\n" + dex_line], files=list(res), contents=res)
    )
    # 单文本候选上限确实漏扫：仍是 DEX 覆盖缺口
    assert dex_cand.meta["dex_strings_truncated"] is True
    assert "backend_credential_budget_exhausted" not in dex_cand.meta

    two = {"assets/two.txt": f'tencent_secret_key = "{valid}"\ntencent_secret_key = "{valid}"'.encode("utf-8")}
    res_cap = BackendCredentialAnalyzer().analyze(_Ctx(dex=[dex_line], files=list(two), contents=two))
    assert res_cap.meta["backend_credential_budget_exhausted"] == 1
    assert "dex_strings_truncated" not in res_cap.meta
    assert {lead.value for lead in res_cap.leads} == {
        "qiniu:qiniu_secret_key=SYNTH_INVALID_QINIU_SHORT_123456",
        f"tencent_cloud:tencent_secret_key={valid}",
    }
    assert all(valid not in lead.notes for lead in res_cap.leads)


def test_toml_uses_tomllib_and_ignores_multiline_example_body() -> None:
    real_val = "SYNTH_INVALID_TOML_ACTUAL_FIELD_1111"
    doc_basic = "SYNTH_INVALID_TOML_DOC_BASIC_2222222"
    doc_literal = "SYNTH_INVALID_TOML_DOC_LITERAL_33333"
    broken_val = "SYNTH_INVALID_TOML_BROKEN_VAL_444444"
    contents = {
        "assets/config/app.toml": (
            "[cloud]\n"
            f'qiniu_secret_key = "{real_val}"\n'
            "[docs]\n"
            'example = """\n'
            f'tencent_secret_key = "{doc_basic}"\n'
            '"""\n'
            "literal_example = '''\n"
            f'aliyun_access_key_secret = "{doc_literal}"\n'
            "'''\n"
        ),
        # 畸形 TOML 不回退正则，即使含合法整行 KV
        "assets/config/broken.toml": f'[broken\nagora_app_certificate = "{broken_val}"\n',
    }
    ctx = _Ctx(files=list(contents), contents={p: t.encode("utf-8") for p, t in contents.items()})
    result = BackendCredentialAnalyzer().analyze(ctx)
    assert [lead.value for lead in result.leads] == [f"qiniu:qiniu_secret_key={real_val}"]
    notes_blob = json.dumps([lead.notes for lead in result.leads], ensure_ascii=False)
    for secret in (real_val, doc_basic, doc_literal, broken_val):
        assert secret not in notes_blob


def test_txt_neutral_routing_accepts_strict_json_and_preserves_json_nonfallback() -> None:
    txt_json_val = "SYNTH_INVALID_TXT_STRICT_JSON_111111"
    txt_kv_val = "SYNTH_INVALID_TXT_PLAIN_KV_22222222"
    bad_json_val = "SYNTH_INVALID_JSON_NONFALLBACK_3333"
    contents = {
        "assets/config/payload.txt": json.dumps({"qiniu_secret_key": txt_json_val}),
        "assets/config/plain.txt": f'upyun_secret_key = "{txt_kv_val}"\n',
        "assets/config/strict_bad.json": f'tencent_secret_key = "{bad_json_val}"\n',
    }
    ctx = _Ctx(files=list(contents), contents={p: t.encode("utf-8") for p, t in contents.items()})
    result = BackendCredentialAnalyzer().analyze(ctx)
    assert {lead.value for lead in result.leads} == {
        f"qiniu:qiniu_secret_key={txt_json_val}",
        f"upyun:upyun_secret_key={txt_kv_val}",
    }
    notes_blob = json.dumps([lead.notes for lead in result.leads], ensure_ascii=False)
    for secret in (txt_json_val, txt_kv_val, bad_json_val):
        assert secret not in notes_blob


def test_json_duplicate_exact_fields_preserve_sources() -> None:
    val_a = "SYNTH_INVALID_DUP_JSON_VAL_A_111111"
    val_b = "SYNTH_INVALID_DUP_JSON_VAL_B_222222"
    val_c = "SYNTH_INVALID_DUP_JSON_VAL_C_333333"
    contents = {
        "assets/config/dup.json": (
            f'{{"qiniu_secret_key": "{val_a}", "qiniu_secret_key": "{val_b}", '
            f'"upyun_secret_key": "{val_c}", "upyun_secret_key": "false"}}'
        ),
    }
    ctx = _Ctx(files=list(contents), contents={p: t.encode("utf-8") for p, t in contents.items()})
    result = BackendCredentialAnalyzer().analyze(ctx)
    by_val = {lead.value: lead for lead in result.leads}
    qiniu_a = f"qiniu:qiniu_secret_key={val_a}"
    qiniu_b = f"qiniu:qiniu_secret_key={val_b}"
    upyun_c = f"upyun:upyun_secret_key={val_c}"
    assert set(by_val) == {qiniu_a, qiniu_b, upyun_c}
    assert [(ev.source, ev.location, ev.snippet) for ev in by_val[qiniu_a].source_refs] == [
        ("resource", "assets/config/dup.json", "[REDACTED] #1"),
    ]
    assert [(ev.source, ev.location, ev.snippet) for ev in by_val[qiniu_b].source_refs] == [
        ("resource", "assets/config/dup.json", "[REDACTED] #1"),
    ]
    assert [(ev.source, ev.location, ev.snippet) for ev in by_val[upyun_c].source_refs] == [
        ("resource", "assets/config/dup.json", "[REDACTED] #1"),
    ]
    notes_blob = json.dumps([lead.notes for lead in result.leads], ensure_ascii=False)
    for secret in (val_a, val_b, val_c):
        assert secret not in notes_blob


_REFS_CAPPED = "来源引用已截断"


def test_ref_cap_after_full_scan_is_output_truncation_not_coverage() -> None:
    assert bc_mod._MAX_CLOUD_REFS_PER_HIT == 64
    qiniu_line = 'qiniu_secret_key = "SYNTH_INVALID_QINIU_SHORT_123456"'
    tencent_val = "SYNTH_INVALID_CAP_VALID_VALUE_123456"
    upyun_val = "SYNTH_INVALID_INI_SECTION_VALUE_22222"
    qiniu_hit = "qiniu:qiniu_secret_key=SYNTH_INVALID_QINIU_SHORT_123456"
    tencent_hit = f"tencent_cloud:tencent_secret_key={tencent_val}"
    upyun_hit = f"upyun:upyun_secret_key={upyun_val}"

    # 恰好 64 次：不截断
    exact = BackendCredentialAnalyzer().analyze(_Ctx(dex=[qiniu_line] * 64))
    assert len(exact.leads[0].source_refs) == 64
    assert _REFS_CAPPED not in exact.leads[0].notes

    # 65 条 DEX 串全部遍历：无全局 DEX 缺口，线索标题注明引用截断
    dex_only = BackendCredentialAnalyzer().analyze(_Ctx(dex=[qiniu_line] * 65))
    assert "dex_strings_truncated" not in dex_only.meta
    assert "backend_credential_budget_exhausted" not in dex_only.meta
    [dex_lead] = dex_only.leads
    assert dex_lead.value == qiniu_hit
    assert [e.snippet for e in dex_lead.source_refs] == [f"[REDACTED] #{n}" for n in range(1, 65)]
    assert f"{_REFS_CAPPED}：仅列确定性排序最小的 64 条" in dex_lead.notes

    # 仅资源：单文件 65 次（未达候选上限）不记资源预算；另一组不受影响
    res = {
        "assets/cap/many.txt": "\n".join([f'tencent_secret_key = "{tencent_val}"'] * 65).encode("utf-8"),
        "assets/cap/one.txt": f'upyun_secret_key = "{upyun_val}"'.encode("utf-8"),
    }
    res_only = BackendCredentialAnalyzer().analyze(_Ctx(files=list(res), contents=res))
    assert "backend_credential_budget_exhausted" not in res_only.meta
    assert "dex_strings_truncated" not in res_only.meta
    by_val = {lead.value: lead for lead in res_only.leads}
    assert set(by_val) == {tencent_hit, upyun_hit}
    assert len(by_val[tencent_hit].source_refs) == 64
    assert _REFS_CAPPED in by_val[tencent_hit].notes
    assert len(by_val[upyun_hit].source_refs) == 1
    assert _REFS_CAPPED not in by_val[upyun_hit].notes

    # DEX + 资源同组合计 70 次：两侧都不置全局缺口，按排序保留 40 条 DEX + 24 条资源
    mixed_res = {"assets/cap/qiniu.txt": "\n".join([qiniu_line] * 30).encode("utf-8")}
    mixed = BackendCredentialAnalyzer().analyze(
        _Ctx(dex=[qiniu_line] * 40, files=list(mixed_res), contents=mixed_res)
    )
    assert "dex_strings_truncated" not in mixed.meta
    assert "backend_credential_budget_exhausted" not in mixed.meta
    [mixed_lead] = mixed.leads
    sources = [e.source for e in mixed_lead.source_refs]
    assert sources == ["dex"] * 40 + ["resource"] * 24
    assert mixed_lead.source_refs[-1].snippet == "[REDACTED] #24"
    assert _REFS_CAPPED in mixed_lead.notes

    notes_blob = json.dumps(
        [lead.notes for r in (dex_only, res_only, mixed) for lead in r.leads],
        ensure_ascii=False,
    )
    for secret in ("SYNTH_INVALID_QINIU_SHORT_123456", tencent_val, upyun_val):
        assert secret not in notes_blob


def test_txt_leading_section_header_is_config_not_json_array() -> None:
    section_val = "SYNTH_INVALID_TXT_SECTION_VALUE_11111"
    array_val = "SYNTH_INVALID_TXT_JSON_ARRAY_2222222"
    quoted_val = "SYNTH_INVALID_TXT_BAD_ARRAY_Q_333333"
    object_val = "SYNTH_INVALID_TXT_BAD_ARRAY_O_444444"
    literal_val = "SYNTH_INVALID_TXT_BAD_ARRAY_L_555555"
    strict_val = "SYNTH_INVALID_JSON_SECTION_STRICT_66"
    contents = {
        # 前导 BOM + 空行后首个非空行为 [section]，末行 [footer] 以 ] 收尾：按 INI 实际选项判定，不当 JSON 数组
        "assets/config/sectioned.txt": (
            b"\xef\xbb\xbf" + f'\n[cloud.prod]\nupyun_secret_key = "{section_val}"\n[footer]\n'.encode("utf-8")
        ),
        # 合法 JSON 数组 .txt：仍走 JSON
        "assets/config/array.txt": json.dumps([{"qiniu_secret_key": array_val}]).encode("utf-8"),
        # 首元素为引号 / 对象 / JSON 字面量的畸形数组：不是 section 头，JSON 失败且不回退正则
        "assets/config/bad_quoted.txt": f'["cloud"]\ntencent_secret_key = "{quoted_val}"\n]'.encode("utf-8"),
        "assets/config/bad_object.txt": (
            f'[{{"a": 1}},\naliyun_access_key_secret = "{object_val}"\n]'.encode("utf-8")
        ),
        "assets/config/bad_literal.txt": f'[true]\nrongcloud_app_secret = "{literal_val}"\n]'.encode("utf-8"),
        # .json 严格：即便以 [section] 开头也不回退
        "assets/config/sectioned.json": f'[cloud]\nagora_app_certificate = "{strict_val}"\n[footer]'.encode("utf-8"),
    }
    result = BackendCredentialAnalyzer().analyze(_Ctx(files=list(contents), contents=contents))
    assert {lead.value for lead in result.leads} == {
        f"upyun:upyun_secret_key={section_val}",
        f"qiniu:qiniu_secret_key={array_val}",
    }
    assert {lead.value: [e.location for e in lead.source_refs] for lead in result.leads} == {
        f"upyun:upyun_secret_key={section_val}": ["assets/config/sectioned.txt"],
        f"qiniu:qiniu_secret_key={array_val}": ["assets/config/array.txt"],
    }
    notes_blob = json.dumps([lead.notes for lead in result.leads], ensure_ascii=False)
    for secret in (section_val, array_val, quoted_val, object_val, literal_val, strict_val):
        assert secret not in notes_blob


def test_ini_continuation_lines_and_multiline_values_are_not_literals() -> None:
    dup_a = "SYNTH_INVALID_INI_DUP_VALUE_A_111111"
    dup_b = "SYNTH_INVALID_INI_DUP_VALUE_B_222222"
    cont_val = "SYNTH_INVALID_INI_CONTINUATION_33333"
    gap_val = "SYNTH_INVALID_INI_BLANK_GAP_CONT_4444"
    multi_val = "SYNTH_INVALID_INI_MULTILINE_HEAD_5555"
    txt_cont_val = "SYNTH_INVALID_TXT_SECTION_CONT_666666"
    txt_val = "SYNTH_INVALID_TXT_SECTION_REAL_777777"
    malformed_val = "SYNTH_INVALID_INI_MALFORMED_88888888"
    sectionless_val = "SYNTH_INVALID_INI_SECTIONLESS_999999"
    contents = {
        "assets/config/cloud.ini": (
            "[cloud]\n"
            f'qiniu_secret_key = "{dup_a}"\n'
            "description = first line\n"
            f'  upyun_secret_key = "{cont_val}"\n'
            "notes =\n"
            "\n"
            "; 空行与整行注释不截断值\n"
            f'    aliyun_access_key_secret = "{gap_val}"\n'
            f'tencent_secret_key = "{multi_val}"\n'
            "  continued tail\n"
            "[cloud]\n"
            f'qiniu_secret_key = "{dup_b}"\n'
        ).encode("utf-8"),
        "assets/config/sectioned_cont.txt": (
            b"\xef\xbb\xbf"
            + (
                "[cloud.prod]\n"
                f'rongcloud_app_secret = "{txt_cont_val}"\n'
                "\tcontinued tail\n"
                f'agora_app_certificate = "{txt_val}"\n'
            ).encode("utf-8")
        ),
        # 无分隔符的行 / 缺 section 头：畸形 INI，整份放弃且不回退正则
        "assets/config/malformed.ini": (
            f'[cloud]\nhuaweicloud_sdk_sk = "{malformed_val}"\nthis line has no delimiter\n'
        ).encode("utf-8"),
        "assets/config/sectionless.ini": f'huaweicloud_sdk_sk = "{sectionless_val}"\n'.encode("utf-8"),
    }
    result = BackendCredentialAnalyzer().analyze(_Ctx(files=list(contents), contents=contents))
    qiniu_a = f"qiniu:qiniu_secret_key={dup_a}"
    qiniu_b = f"qiniu:qiniu_secret_key={dup_b}"
    agora_hit = f"agora:agora_app_certificate={txt_val}"
    by_val = {lead.value: lead for lead in result.leads}
    assert set(by_val) == {qiniu_a, qiniu_b, agora_hit}
    # 重复实际选项不同原始值各自保留
    assert [(e.source, e.location, e.snippet) for e in by_val[qiniu_a].source_refs] == [
        ("resource", "assets/config/cloud.ini", "[REDACTED] #1"),
    ]
    assert [(e.source, e.location, e.snippet) for e in by_val[qiniu_b].source_refs] == [
        ("resource", "assets/config/cloud.ini", "[REDACTED] #1"),
    ]
    assert [e.location for e in by_val[agora_hit].source_refs] == ["assets/config/sectioned_cont.txt"]
    assert "backend_credential_budget_exhausted" not in result.meta
    notes_blob = json.dumps([lead.notes for lead in result.leads], ensure_ascii=False)
    for secret in (dup_a, dup_b, cont_val, gap_val, multi_val, txt_cont_val, txt_val, malformed_val, sectionless_val):
        assert secret not in notes_blob


def test_structured_recursion_limit_is_source_specific_coverage_not_syntax_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sentinel = "SYNTH_DEEP_NESTING_SENTINEL"
    valid = "SYNTH_INVALID_DEEP_NEST_VALUE_123456"
    real_json_loads = bc_mod.json.loads
    real_toml_loads = bc_mod.tomllib.loads

    # 仅对含哨兵的小夹具模拟解析器递归超限，其余输入走真实解析器
    def json_loads(text, **kwargs):
        if isinstance(text, str) and sentinel in text:
            raise RecursionError("synthetic nesting depth")
        return real_json_loads(text, **kwargs)

    def toml_loads(text, **kwargs):
        if isinstance(text, str) and sentinel in text:
            raise RecursionError("synthetic nesting depth")
        return real_toml_loads(text, **kwargs)

    monkeypatch.setattr(bc_mod.json, "loads", json_loads)
    monkeypatch.setattr(bc_mod.tomllib, "loads", toml_loads)
    deep_doc = json.dumps({"qiniu_secret_key": valid, "pad": sentinel})

    json_res = {
        "assets/config/deep.json": deep_doc.encode("utf-8"),
        "assets/config/ok.json": json.dumps({"upyun_secret_key": valid}).encode("utf-8"),
    }
    res = BackendCredentialAnalyzer().analyze(_Ctx(files=list(json_res), contents=json_res))
    assert [lead.value for lead in res.leads] == [f"upyun:upyun_secret_key={valid}"]
    assert _REFS_CAPPED not in res.leads[0].notes
    assert res.meta["backend_credential_budget_exhausted"] == 1
    assert "dex_strings_truncated" not in res.meta

    toml_res = {"assets/config/deep.toml": f'[cloud]\nqiniu_secret_key = "{valid}"\n# {sentinel}\n'.encode("utf-8")}
    toml = BackendCredentialAnalyzer().analyze(_Ctx(files=list(toml_res), contents=toml_res))
    assert toml.leads == []
    assert toml.meta["backend_credential_budget_exhausted"] == 1
    assert "dex_strings_truncated" not in toml.meta

    dex = BackendCredentialAnalyzer().analyze(_Ctx(dex=[deep_doc]))
    assert dex.leads == []
    assert dex.meta["dex_strings_truncated"] is True
    assert "backend_credential_budget_exhausted" not in dex.meta

    # 语法畸形仍整份放弃且不置覆盖键
    bad_res = {
        "assets/config/bad.json": ('{"qiniu_secret_key": "' + valid + '", ').encode("utf-8"),
        "assets/config/bad.toml": f'[broken\nqiniu_secret_key = "{valid}"\n'.encode("utf-8"),
    }
    bad = BackendCredentialAnalyzer().analyze(
        _Ctx(dex=['{"upyun_secret_key": "' + valid + '",}'], files=list(bad_res), contents=bad_res)
    )
    assert bad.leads == []
    assert "backend_credential_budget_exhausted" not in bad.meta
    assert "dex_strings_truncated" not in bad.meta


def test_config_keys_protected_cloud_key_absent_or_blank_value_emits_no_marker() -> None:
    present_val = "SYNTH_INVALID_CK_PRESENT_VALUE_123456"
    manifest_xml = (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.synth">\n'
        "  <application>\n"
        '    <meta-data android:name="tencent_secret_key"/>\n'
        '    <meta-data android:name="aliyun_access_key_secret" android:value=""/>\n'
        '    <meta-data android:name="qiniu_secret_key" android:value="   "/>\n'
        f'    <meta-data android:name="upyun_secret_key" android:value="{present_val}"/>\n'
        "  </application>\n"
        "</manifest>\n"
    )
    result = ConfigKeysAnalyzer().analyze(_Ctx(manifest_xml=manifest_xml))
    assert [lead.value for lead in result.leads] == [f"upyun_secret_key={present_val}"]
    assert len(result.findings) == 1
    assert "upyun_secret_key" in result.findings[0].title
    assert present_val not in result.findings[0].title
    assert result.meta["config_key_count"] == 1
    assert [(e.source, e.location, e.snippet) for e in result.leads[0].source_refs] == [
        ("manifest", "meta-data[upyun_secret_key]", f"upyun_secret_key={present_val}")
    ]
    assert present_val not in result.leads[0].notes


def test_expanded_yaml_js_ts_html_arsc_scanning_and_csv_help_exclusions() -> None:
    from tests.test_arsc_strings import _build_arsc, _build_type_chunk

    legacy_basic_js = "Authorization: Basic " + base64.b64encode(b"admin:LegacyPass123").decode("ascii")
    legacy_basic_html = "Authorization: Basic " + base64.b64encode(b"ops:KpqwzxMnnv319").decode("ascii")
    code_help_val = "SYNTH_INVALID_CODE_HELP_STRING_11111"
    js_real_val = "SYNTH_INVALID_JS_OBJ_SECRET_11111"
    ts_real_val = "SYNTH_INVALID_TS_ASSIGN_SECRET_22"
    yaml_val = "SYNTH_INVALID_YAML_DOC_BLOCK_2222222"
    html_val = "SYNTH_INVALID_HTML_DOC_SNIPPET_66666"
    csv_val = "SYNTH_INVALID_CSV_ROW_SNIPPET_777777"
    json_val = "SYNTH_INVALID_EXPLICIT_JSON_CFG_33333"
    props_val = "SYNTH_INVALID_EXPLICIT_PROPS_CFG_4444"
    env_val = "SYNTH_INVALID_EXPLICIT_ENV_CFG_888888"
    raw_ini_val = "SYNTH_INVALID_RAW_QUALIFIED_INI_55555"
    arsc_val = "SYNTH_INVALID_ARSC_COMPILED_999999"

    # 多行模板字符串里的帮助文本与 JS 伪相似表达式（backup / == / +）不触发误报
    code_help = (
        f'const HELP = `\nqiniu_secret_key = "{code_help_val}"\n`;\n'
        f'const qiniu_secret_key_backup = "{code_help_val}";\n'
        f'if (qiniu_secret_key == "{code_help_val}") {{}}\n'
        f'const x = qiniu_secret_key = "{code_help_val}" + suffix;\n'
    )
    js_cfg = f'const cfg = {{ qiniu_secret_key: "{js_real_val}" }};\n'
    ts_cfg = f'export const agora_app_certificate = "{ts_real_val}";\n'
    # YAML 仅解析真实映射（忽略注释示例）
    yaml_doc = f'# example:\n#   upyun_secret_key: "{code_help_val}"\nupyun_secret_key: "{yaml_val}"\n'
    html_doc = (
        f'<script>\nconst aliyun_access_key_secret = "{html_val}";\n</script>\n'
        f'<string name="aliyun_access_key_secret">{html_val}</string>\n'
    )
    csv_doc = f'key,value\nagora_app_certificate = "{csv_val}"\n'
    raw_arsc = _build_arsc(
        global_strings=[arsc_val],
        key_strings=["tencent_cloud_secret_key"],
        type_chunks=[_build_type_chunk(type_id=1, entries=[(0, 0x03, 0, 0)])],
    )
    contents: dict[str, bytes] = {
        **{f"assets/www/help{suffix}": code_help.encode("utf-8") for suffix in (".js", ".mjs", ".cjs", ".jsx", ".ts", ".TSX")},
        "assets/www/real.mjs": js_cfg.encode("utf-8"),
        "assets/www/real.tsx": ts_cfg.encode("utf-8"),
        "assets/www/legacy.js": f"{code_help}{legacy_basic_js}\n".encode("utf-8"),
        "assets/www/legacy.html": f"{html_doc}<!-- {legacy_basic_html} -->\n".encode("utf-8"),
        "assets/www/page.html": html_doc.encode("utf-8"),
        "assets/data/export.csv": csv_doc.encode("utf-8"),
        "assets/docs/sample.yaml": yaml_doc.encode("utf-8"),
        "res/raw-zh/doc.yml": yaml_doc.encode("utf-8"),
        "assets/config/cloud.json": json.dumps({"aliyun_access_key_secret": json_val}).encode("utf-8"),
        "assets/config/cloud.properties": f'tencent_secret_key = "{props_val}"\n'.encode("utf-8"),
        "assets/config/cloud.env": f'huaweicloud_sdk_sk = "{env_val}"\n'.encode("utf-8"),
        "res/raw-v24/cloud.ini": f'[cloud]\nrongcloud_app_secret = "{raw_ini_val}"\n'.encode("utf-8"),
        "resources.arsc": raw_arsc,
    }
    ctx = _Ctx(files=list(contents), contents=contents)
    result = BackendCredentialAnalyzer().analyze(ctx)
    by_val = {lead.value: sorted({e.location for e in lead.source_refs}) for lead in result.leads}
    assert by_val == {
        "Basic admin:LegacyPass123": ["assets/www/legacy.js"],
        "Basic ops:KpqwzxMnnv319": ["assets/www/legacy.html"],
        f"qiniu:qiniu_secret_key={js_real_val}": ["assets/www/real.mjs"],
        f"agora:agora_app_certificate={ts_real_val}": ["assets/www/real.tsx"],
        f"upyun:upyun_secret_key={yaml_val}": ["assets/docs/sample.yaml", "res/raw-zh/doc.yml"],
        f"aliyun:aliyun_access_key_secret={html_val}": ["assets/www/legacy.html", "assets/www/page.html"],
        f"aliyun:aliyun_access_key_secret={json_val}": ["assets/config/cloud.json"],
        f"tencent_cloud:tencent_secret_key={props_val}": ["assets/config/cloud.properties"],
        f"huawei_cloud:huaweicloud_sdk_sk={env_val}": ["assets/config/cloud.env"],
        f"rongcloud:rongcloud_app_secret={raw_ini_val}": ["res/raw-v24/cloud.ini"],
        f"tencent_cloud:tencent_cloud_secret_key={arsc_val}": ["resources.arsc:string/tencent_cloud_secret_key"],
    }
    for key in (
        "backend_credential_budget_exhausted",
        "backend_credential_read_failed",
        "backend_credential_oversize_skipped",
    ):
        assert key not in result.meta
    notes_blob = json.dumps([lead.notes for lead in result.leads], ensure_ascii=False)
    for secret in (code_help_val, js_real_val, ts_real_val, yaml_val, html_val, csv_val, json_val, props_val, env_val, raw_ini_val, arsc_val):
        assert secret not in notes_blob


def test_json_numeric_tokens_never_candidates_and_do_not_drop_document() -> None:
    sibling_val = "SYNTH_INVALID_JSON_NUMERIC_SIBLING_11"
    num_sibling_val = "SYNTH_INVALID_JSON_NUM_KEY_SIBLING_44"
    dex_val = "SYNTH_INVALID_DEX_NUMERIC_SIBLING_222"
    nan_val = "SYNTH_INVALID_JSON_NAN_SIBLING_3333333"
    bad_num_val = "SYNTH_INVALID_JSON_BAD_NUM_SIBLING_555"
    # 哨兵本身非字符串，且超长整数不触发 CPython 默认 int 位数上限（4300）；夹具仅数 KB
    long_int = "7" * 20
    assert not isinstance(bc_mod._json_number_sentinel(long_int), str)
    giant_int = "9" * 5000

    def numeric_doc(key: str, val: str) -> str:
        return (
            '{"build": ' + giant_int + ', "ratio": -1.5e999, "' + key + '": "' + val + '", '
            '"list": [' + giant_int + ", 0.25]}"
        )

    contents = {
        "assets/config/numeric_sibling.json": numeric_doc("qiniu_secret_key", sibling_val),
        # 合法 JSON 数值作为精确键值：整份文档正常解析，但数值本身不作候选、不转成字符串，同文档字符串兄弟键仍命中
        "assets/config/numeric_value.json": (
            '{"upyun_secret_key": '
            + long_int
            + ', "agora_app_certificate": '
            + giant_int
            + ', "tencent_secret_key": 1.5e300, "rongcloud_app_secret": "'
            + num_sibling_val
            + '"}'
        ),
        # 非法数值语法（前导零 / 缺小数位）与 NaN / Infinity 仍按严格 JSON 拒绝：整份放弃且不置覆盖键
        "assets/config/bad_leading_zero.json": '{"aliyun_access_key_secret": "' + bad_num_val + '", "n": 01}',
        "assets/config/bad_trailing_dot.json": '{"aliyun_access_key_secret": "' + bad_num_val + '", "n": 1.}',
        "assets/config/nan.json": '{"aliyun_access_key_secret": "' + nan_val + '", "x": NaN}',
        "assets/config/inf.json": '{"aliyun_access_key_secret": "' + nan_val + '", "x": -Infinity}',
    }
    result = BackendCredentialAnalyzer().analyze(
        _Ctx(
            dex=[numeric_doc("huaweicloud_sdk_sk", dex_val)],
            files=list(contents),
            contents={p: t.encode("utf-8") for p, t in contents.items()},
        )
    )
    assert {lead.value: [e.location for e in lead.source_refs] for lead in result.leads} == {
        f"qiniu:qiniu_secret_key={sibling_val}": ["assets/config/numeric_sibling.json"],
        f"rongcloud:rongcloud_app_secret={num_sibling_val}": ["assets/config/numeric_value.json"],
        f"huawei_cloud:huaweicloud_sdk_sk={dex_val}": ["dex_strings"],
    }
    assert "backend_credential_budget_exhausted" not in result.meta
    assert "dex_strings_truncated" not in result.meta
    notes_blob = json.dumps([lead.notes for lead in result.leads], ensure_ascii=False)
    for secret in (sibling_val, num_sibling_val, dex_val, nan_val, bad_num_val, long_int):
        assert secret not in notes_blob

def test_ini_narrow_section_name_rejects_embedded_space_whole_document() -> None:
    ok_val = "SYNTH_INVALID_INI_NARROW_SECTION_OK_1"
    head_val = "SYNTH_INVALID_INI_SPACED_HEADER_22222"
    mid_val = "SYNTH_INVALID_INI_SPACED_MID_DOC_33333"
    contents = {
        "assets/config/narrow.ini": f'[cloud.prod-1]\nqiniu_secret_key = "{ok_val}"\n',
        # configparser 接受 [cloud prod]；本分析器窄语法刻意拒绝，整份放弃
        "assets/config/spaced.ini": f'[cloud prod]\nupyun_secret_key = "{head_val}"\n',
        # 后出现的含空白 section 名使前段合法选项随整份文档一并放弃
        "assets/config/spaced_mid.ini": (
            f'[cloud]\ntencent_secret_key = "{mid_val}"\n[cloud prod]\nagora_app_certificate = "{mid_val}"\n'
        ),
    }
    result = BackendCredentialAnalyzer().analyze(
        _Ctx(files=list(contents), contents={p: t.encode("utf-8") for p, t in contents.items()})
    )
    assert {lead.value: [e.location for e in lead.source_refs] for lead in result.leads} == {
        f"qiniu:qiniu_secret_key={ok_val}": ["assets/config/narrow.ini"],
    }
    assert "backend_credential_budget_exhausted" not in result.meta
    notes_blob = json.dumps([lead.notes for lead in result.leads], ensure_ascii=False)
    for secret in (ok_val, head_val, mid_val):
        assert secret not in notes_blob


_PLATFORM_JSON_DECOY = "SYNTH_INVALID_PLATFORM_JSON_DECOY_1111"
_PLATFORM_TOML_DECOY = "SYNTH_INVALID_PLATFORM_TOML_DECOY_2222"
_PLATFORM_DEX_DECOY = "SYNTH_INVALID_PLATFORM_DEX_DECOY_33333"


def _platform_gate_ctx(platform: str) -> _Ctx:
    legacy_basic = "Authorization: Basic " + base64.b64encode(b"admin:LegacyPass123").decode("ascii")
    contents = {
        "web/config.json": json.dumps(
            {"aliyun_access_key_secret": _PLATFORM_JSON_DECOY, "auth_header": legacy_basic}
        ).encode("utf-8"),
        # .toml：通用文本资源（C4c 起），非应用样本上下文只走 legacy 规则、不产云候选
        "web/cloud.toml": f'aliyun_access_key_secret = "{_PLATFORM_TOML_DECOY}"\n'.encode("utf-8"),
    }
    return _Ctx(
        dex=[f'qiniu_secret_key = "{_PLATFORM_DEX_DECOY}"'],
        files=list(contents),
        contents=contents,
        platform=platform,
    )


@pytest.mark.parametrize("platform", ["android", "ios", "windows"])
def test_cloud_recognition_covers_app_sample_platforms(platform: str) -> None:
    ctx = _platform_gate_ctx(platform)
    result = BackendCredentialAnalyzer().analyze(ctx)
    assert {lead.value: sorted(e.location for e in lead.source_refs) for lead in result.leads} == {
        "Basic admin:LegacyPass123": ["web/config.json"],
        f"aliyun:aliyun_access_key_secret={_PLATFORM_JSON_DECOY}": ["web/config.json"],
        f"aliyun:aliyun_access_key_secret={_PLATFORM_TOML_DECOY}": ["web/cloud.toml"],
        f"qiniu:qiniu_secret_key={_PLATFORM_DEX_DECOY}": ["dex_strings"],
    }
    assert ctx.reads == ["web/config.json", "web/cloud.toml"]


def test_cloud_recognition_skips_web_observation_context(monkeypatch: pytest.MonkeyPatch) -> None:

    loads: list[int] = []
    real_load = BackendCredentialAnalyzer._load_cloud_provider_rules

    def counting_load(self):
        loads.append(1)
        return real_load(self)

    monkeypatch.setattr(BackendCredentialAnalyzer, "_load_cloud_provider_rules", counting_load)
    web_ctx = _platform_gate_ctx("web")
    web = BackendCredentialAnalyzer().analyze(web_ctx)
    assert loads == []
    # legacy 照旧命中同一 web/*.json；云精确键诱饵不产候选。.toml 已是通用文本资源，按 legacy 读取。
    assert [lead.value for lead in web.leads] == ["Basic admin:LegacyPass123"]
    assert web_ctx.reads == ["web/config.json", "web/cloud.toml"]
    assert web.meta["backend_credential_count"] == 1
    assert "dex_strings_truncated" not in web.meta
    assert "backend_credential_budget_exhausted" not in web.meta
    blob = json.dumps(
        [lead.value + (lead.notes or "") for lead in web.leads]
        + [e.snippet for lead in web.leads for e in lead.source_refs],
        ensure_ascii=False,
    )
    for decoy in (_PLATFORM_JSON_DECOY, _PLATFORM_TOML_DECOY, _PLATFORM_DEX_DECOY):
        assert decoy not in blob
    assert all(e.snippet == "[REDACTED]" for lead in web.leads for e in lead.source_refs)
    assert all("[REDACTED]" not in lead.value for lead in web.leads)


def test_android_empty_cloud_rules_do_not_enumerate_cloud_only_reads(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(BackendCredentialAnalyzer, "_load_cloud_provider_rules", lambda self: [])
    ctx = _platform_gate_ctx("android")
    result = BackendCredentialAnalyzer().analyze(ctx)
    assert [lead.value for lead in result.leads] == ["Basic admin:LegacyPass123"]
    assert ctx.reads == ["web/config.json", "web/cloud.toml"]


def test_manifest_reference_only_protected_cloud_keys_emit_nothing() -> None:
    present_val = "SYNTH_INVALID_CK_REF_PRESENT_VALUE_1234"
    protected_refs = (
        ("tencent_secret_key", 'android:resource="2131755026"'),
        ("aliyun_access_key_secret", 'android:resource="@7F0E0012"'),
        ("agora_app_certificate", 'android:value="@string/synth_agora_cert"'),
    )
    manifest_xml = (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.synth">\n'
        "  <application>\n"
        + "".join(f'    <meta-data android:name="{name}" {attr}/>\n' for name, attr in protected_refs)
        + f'    <meta-data android:name="upyun_secret_key" android:value="{present_val}"/>\n'
        '    <meta-data android:name="APP_UNLISTED_META_RES" android:resource="2131755099"/>\n'
        '    <meta-data android:name="APP_UNLISTED_META_REF" android:value="@string/app_plain"/>\n'
        "  </application>\n"
        "</manifest>\n"
    )
    result = ConfigKeysAnalyzer().analyze(_Ctx(manifest_xml=manifest_xml))
    # 受保护键仅不可解析引用 → 整条丢弃；字面量受保护键保留原始值；不可解析资源 ID 回退 @资源引用
    assert [lead.value for lead in result.leads] == [
        f"upyun_secret_key={present_val}",
        "APP_UNLISTED_META_RES=@资源引用",
        "APP_UNLISTED_META_REF=@资源引用",
    ]
    assert len(result.findings) == 1
    assert "upyun_secret_key" in result.findings[0].title
    assert present_val not in result.findings[0].title
    assert result.meta["config_key_count"] == 3
    blob = json.dumps(
        [lead.value + (lead.notes or "") + (lead.subject or "") for lead in result.leads]
        + [e.location + e.snippet for lead in result.leads for e in lead.source_refs],
        ensure_ascii=False,
    )
    for name, _attr in protected_refs:
        assert name not in blob
    for token in ("2131755026", "7F0E0012", "synth_agora_cert"):
        assert token not in blob


def test_cloud_only_read_none_counts_read_failed_but_empty_file_and_legacy_none_do_not() -> None:
    valid = "SYNTH_INVALID_CLOUD_ONLY_NONE_READ_111"
    ok_cfg = f'qiniu_secret_key = "{valid}"\n'.encode("utf-8")
    # gone_cfg：已准入（声明大小合法）但读取返回 None；empty_cfg：成功读到 b""；legacy_missing.txt：legacy 读到 None
    files = ["assets/legacy_missing.txt", "res/raw-v24/gone_cfg", "res/raw-v24/empty_cfg", "res/raw-v24/ok_cfg"]
    contents = {"res/raw-v24/empty_cfg": b"", "res/raw-v24/ok_cfg": ok_cfg}
    ctx = _Ctx(files=files, contents=contents, sizes={"res/raw-v24/gone_cfg": 32})
    result = BackendCredentialAnalyzer().analyze(ctx)
    assert ctx.reads == files
    assert [lead.value for lead in result.leads] == [f"qiniu:qiniu_secret_key={valid}"]
    assert result.meta["backend_credential_read_failed"] == 1
    assert "backend_credential_oversize_skipped" not in result.meta
    assert "backend_credential_budget_exhausted" not in result.meta

    # 对照：空文件与 legacy None 均不记读失败
    control_files = ["assets/legacy_missing.txt", "res/raw-v24/empty_cfg", "res/raw-v24/ok_cfg"]
    control = BackendCredentialAnalyzer().analyze(_Ctx(files=control_files, contents=contents))
    assert [lead.value for lead in control.leads] == [f"qiniu:qiniu_secret_key={valid}"]
    assert "backend_credential_read_failed" not in control.meta
    notes_blob = json.dumps([lead.notes for lead in result.leads + control.leads], ensure_ascii=False)
    assert valid not in notes_blob


def test_properties_backslash_continuation_lines_are_not_literals() -> None:
    head_val = "SYNTH_INVALID_PROPS_CONT_HEAD_1111111"
    cont_val = "SYNTH_INVALID_PROPS_CONT_LINE_2222222"
    deep_val = "SYNTH_INVALID_PROPS_CONT_DEEP_3333333"
    crlf_val = "SYNTH_INVALID_PROPS_CONT_CRLF_4444444"
    indep_val = "SYNTH_INVALID_PROPS_INDEPENDENT_55555"
    even_val = "SYNTH_INVALID_PROPS_EVEN_BACKSLASH_66"
    comment_val = "SYNTH_INVALID_PROPS_AFTER_COMMENT_777"
    contents = {
        "assets/config/cloud.properties": (
            # 被续行延展的选项本身及其续行都不是字面量
            f'qiniu_secret_key = "{head_val}"\\\n'
            "  tail\n"
            "description = first \\\n"
            f'upyun_secret_key = "{cont_val}"\n'
            # 多级续行：中间行仍为奇数反斜杠，末级续行也不作字面量
            "notes = a \\\n"
            "  b \\\\\\\n"
            f'aliyun_access_key_secret = "{deep_val}"\n'
            # 续行结束后的独立行仍可判定
            f'rongcloud_app_secret = "{indep_val}"\n'
            # CRLF 行尾：去回车后按奇数反斜杠续行
            "crlf = y \\\r\n"
            f'huaweicloud_sdk_sk = "{crlf_val}"\r\n'
            # 偶数个反斜杠不续行
            "path = C:\\\\\n"
            f'tencent_secret_key = "{even_val}"\n'
            # 注释行即便以奇数反斜杠结尾也不续行
            "# note \\\n"
            f'agora_app_certificate = "{comment_val}"\n'
        ).encode("utf-8"),
    }
    result = BackendCredentialAnalyzer().analyze(_Ctx(files=list(contents), contents=contents))
    assert {lead.value for lead in result.leads} == {
        f"rongcloud:rongcloud_app_secret={indep_val}",
        f"tencent_cloud:tencent_secret_key={even_val}",
        f"agora:agora_app_certificate={comment_val}",
    }
    assert "backend_credential_budget_exhausted" not in result.meta
    notes_blob = json.dumps([lead.notes for lead in result.leads], ensure_ascii=False)
    for secret in (head_val, cont_val, deep_val, crlf_val, indep_val, even_val, comment_val):
        assert secret not in notes_blob


def test_ini_and_sectioned_txt_quoted_option_names_do_not_match_registry_keys() -> None:
    q_ini_double = "SYNTH_INVALID_INI_QUOTED_DOUBLE_11111"
    q_ini_single = "SYNTH_INVALID_INI_QUOTED_SINGLE_22222"
    plain_ini = "SYNTH_INVALID_INI_UNQUOTED_PLAIN_3333"
    q_txt = "SYNTH_INVALID_TXT_QUOTED_OPTION_44444"
    plain_txt = "SYNTH_INVALID_TXT_UNQUOTED_OPTION_555"
    cfg_quoted = "SYNTH_INVALID_CFG_QUOTED_KEY_CTRL_666"
    contents = {
        "assets/config/quoted.ini": (
            "[cloud]\n"
            f'"qiniu_secret_key" = "{q_ini_double}"\n'
            f"'upyun_secret_key' = \"{q_ini_single}\"\n"
            f'aliyun_access_key_secret = "{plain_ini}"\n'
        ).encode("utf-8"),
        "assets/config/quoted_section.txt": (
            "[cloud.prod]\n"
            f'"tencent_secret_key" = "{q_txt}"\n'
            f'agora_app_certificate = "{plain_txt}"\n'
        ).encode("utf-8"),
        # 对照：其他纯文本后缀的通用整行正则策略不变，带引号键仍命中
        "assets/config/quoted.cfg": f'"rongcloud_app_secret" = "{cfg_quoted}"\n'.encode("utf-8"),
    }
    result = BackendCredentialAnalyzer().analyze(_Ctx(files=list(contents), contents=contents))
    assert {lead.value: [e.location for e in lead.source_refs] for lead in result.leads} == {
        f"aliyun:aliyun_access_key_secret={plain_ini}": ["assets/config/quoted.ini"],
        f"agora:agora_app_certificate={plain_txt}": ["assets/config/quoted_section.txt"],
        f"rongcloud:rongcloud_app_secret={cfg_quoted}": ["assets/config/quoted.cfg"],
    }
    notes_blob = json.dumps([lead.notes for lead in result.leads], ensure_ascii=False)
    for secret in (q_ini_double, q_ini_single, plain_ini, q_txt, plain_txt, cfg_quoted):
        assert secret not in notes_blob


@pytest.mark.wallclock
def test_yaml_merge_key_exponential_bomb_and_deep_nesting_fail_closed() -> None:
    """Red-team regression: YAML ``<<:`` merge bombs, cyclic merges, and deep nesting fail closed."""
    import time

    # ~316-byte N=15 YAML merge bomb (2^15 = 32,768 merged pairs if unguarded)
    lines = ["a: &a {k1: v1, k2: v2}"]
    prev = "a"
    for idx in range(1, 16):
        name = f"n{idx}"
        lines.append(f"{name}: &{name} {{<<: [*{prev}, *{prev}]}}")
        prev = name
    yaml_bomb = ("\n".join(lines) + "\n").encode("utf-8")
    cyclic_yaml = b"a: &a\n  <<: *a\n  k: v\n"
    deep_yaml = ("[" * 2000 + "]" * 2000).encode("utf-8")

    for name, payload in (
        ("assets/bomb.yaml", yaml_bomb),
        ("assets/cyclic.yaml", cyclic_yaml),
        ("assets/deep.yaml", deep_yaml),
    ):
        t0 = time.monotonic()
        res = BackendCredentialAnalyzer().analyze(_Ctx(files=[name], contents={name: payload}))
        elapsed = time.monotonic() - t0
        assert res.error is None
        assert res.leads == []
        assert res.meta.get("backend_credential_budget_exhausted") == 1, name
        assert elapsed < 3.0, f"{name} took too long: {elapsed:.2f}s"

    # Control: valid small YAML using <<: merge key still extracts raw cloud credential
    synth_val = "SYNTH_YAML_MERGE_OK_123456"
    valid_yaml = (
        "defaults: &defs\n"
        "  region: cn-hangzhou\n"
        "cloud:\n"
        "  <<: *defs\n"
        f"  aliyun_access_key_secret: \"{synth_val}\"\n"
    ).encode("utf-8")
    ok_res = BackendCredentialAnalyzer().analyze(
        _Ctx(files=["assets/ok.yaml"], contents={"assets/ok.yaml": valid_yaml})
    )
    assert [ld.value for ld in ok_res.leads] == [f"aliyun:aliyun_access_key_secret={synth_val}"]
    assert "backend_credential_budget_exhausted" not in ok_res.meta


@pytest.mark.wallclock
def test_yaml_empty_merge_and_alias_walk_quadratic_dos_fail_fast() -> None:
    """Red-team regression: empty-dict <<: merge sequences and repeated YAML alias walks fail fast."""
    import time

    # 1. Empty-dict <<: sequence merge (5000x5000 and 2000x2000 exercising flatten_mapping charge)
    empty_merge_5k = (
        "a: &a {}\n"
        "b: &b [" + ", ".join(["*a"] * 5000) + "]\n"
        + "\n".join(f"c{i}: {{<<: *b}}" for i in range(5000))
        + "\n"
    ).encode("utf-8")
    empty_merge_2k = (
        "a: &a {}\n"
        "b: &b [" + ", ".join(["*a"] * 2000) + "]\n"
        + "\n".join(f"c{i}: {{<<: *b}}" for i in range(2000))
        + "\n"
    ).encode("utf-8")
    # 2. Repeated scalar-list alias (3000x3000)
    list_alias = (
        "a: &a [" + ", ".join(["1"] * 3000) + "]\n"
        "b: [" + ", ".join(["*a"] * 3000) + "]\n"
    ).encode("utf-8")
    # 3. Repeated dict-alias under distinct parent keys (2000x2000)
    dict_alias_distinct = (
        "a: &a {" + ", ".join(f"x{i}: 1" for i in range(2000)) + "}\n"
        + "\n".join(f"k{i}: *a" for i in range(2000))
        + "\n"
    ).encode("utf-8")

    for name, payload, expect_exhausted in (
        ("assets/empty_merge_5k.yaml", empty_merge_5k, True),
        ("assets/empty_merge_2k.yaml", empty_merge_2k, True),
        ("assets/list_alias.yaml", list_alias, False),
        ("assets/dict_alias.yaml", dict_alias_distinct, True),
    ):
        t0 = time.perf_counter()
        res = BackendCredentialAnalyzer().analyze(_Ctx(files=[name], contents={name: payload}))
        elapsed = time.perf_counter() - t0
        assert res.error is None
        assert res.leads == []
        assert elapsed < 2.0, f"{name} took too long: {elapsed:.2f}s"
        if expect_exhausted:
            assert res.meta.get("backend_credential_budget_exhausted") == 1, name
