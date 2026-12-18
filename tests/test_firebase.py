"""firebase 分析器测试 —— 用 conftest 的 FakeContext 喂合成数据。

覆盖（任务要求的核心断言）：
- res/values/strings.xml 注入键（firebase_database_url / google_api_key / project_id）
  → project_id 的 CONFIG_KEY Lead、databaseURL 的 domain Endpoint、meta["firebase_project_id"]。
- assets/google-services.json → 解析出 project_id / database_url / storage_bucket / api_key。
- firebaseio.com 域名经 infra 仍判"建议调证"（回归护栏：不被误降为"无需调证"）。
- 坏 JSON / 无 firebase 配置 → 不抛、空产出、error 仍为 None。
- Lead 通用字段：CONFIG_KEY、subject 指向 Google/GCP、where_to_request、evidence_to_obtain。
- meta["firebase"] 记录有哪个键记哪个。
"""

from __future__ import annotations

import json

from fxapk.analyzers.firebase import FirebaseAnalyzer
from fxapk.core.infra import ADVICE_INVESTIGATE, classify_domain
from fxapk.core.models import LeadCategory
from tests.conftest import FakeContext


def _analyzer() -> FirebaseAnalyzer:
    return FirebaseAnalyzer()


def _leads_by_value(result) -> dict[str, object]:
    return {lead.value: lead for lead in result.leads}


def _project_id_lead(result):
    for lead in result.leads:
        if lead.category == LeadCategory.CONFIG_KEY and lead.value.startswith(
            "firebase_project_id="
        ):
            return lead
    return None


# ---------------------------------------------------------------------------
# 合成数据
# ---------------------------------------------------------------------------

_STRINGS_XML = (
    '<?xml version="1.0" encoding="utf-8"?>\n'
    "<resources>\n"
    '  <string name="firebase_database_url">'
    "https://demo-proj-default-rtdb.firebaseio.com</string>\n"
    '  <string name="google_api_key">AIzaSyA-FAKE-KEY-1234567890abcdef</string>\n'
    '  <string name="project_id">demo-proj-rat</string>\n'
    '  <string name="gcm_defaultSenderId">123456789012</string>\n'
    '  <string name="google_storage_bucket">demo-proj-rat.appspot.com</string>\n'
    '  <string name="app_name">记账</string>\n'
    "</resources>\n"
)


def _google_services_json() -> bytes:
    return json.dumps(
        {
            "project_info": {
                "project_number": "987654321098",
                "project_id": "json-proj-c2",
                "firebase_url": "https://json-proj-c2.firebaseio.com",
                "storage_bucket": "json-proj-c2.appspot.com",
            },
            "client": [
                {
                    "api_key": [{"current_key": "AIzaSyB-JSON-KEY-abcdef1234567890"}],
                }
            ],
        },
        ensure_ascii=False,
    ).encode("utf-8")


def _strings_ctx() -> FakeContext:
    return FakeContext(
        files={"res/values/strings.xml": _STRINGS_XML.encode("utf-8")},
    )


def _json_ctx() -> FakeContext:
    return FakeContext(
        files={"assets/google-services.json": _google_services_json()},
    )


# ---------------------------------------------------------------------------
# 基本属性
# ---------------------------------------------------------------------------


def test_analyzer_identity() -> None:
    a = _analyzer()
    assert a.name == "firebase"
    assert a.requires == []


# ---------------------------------------------------------------------------
# strings.xml 源
# ---------------------------------------------------------------------------


def test_strings_xml_project_id_lead() -> None:
    result = _analyzer().analyze(_strings_ctx())
    assert result.error is None

    lead = _project_id_lead(result)
    assert lead is not None
    assert lead.value == "firebase_project_id=demo-proj-rat"
    assert lead.category == LeadCategory.CONFIG_KEY
    assert lead.subject is not None and (
        "Google" in lead.subject or "GCP" in lead.subject
    )
    assert lead.where_to_request is not None and "Google" in lead.where_to_request
    assert lead.evidence_to_obtain  # 非空
    # notes 应提示 Firebase 亦正规常用，需结合敏感行为研判。
    assert "正规" in lead.notes


def test_strings_xml_meta_firebase_project_id() -> None:
    result = _analyzer().analyze(_strings_ctx())
    assert result.meta.get("firebase_project_id") == "demo-proj-rat"


def test_strings_xml_meta_firebase_dict() -> None:
    result = _analyzer().analyze(_strings_ctx())
    fb = result.meta.get("firebase")
    assert isinstance(fb, dict)
    assert fb.get("project_id") == "demo-proj-rat"
    assert fb.get("database_url") == "https://demo-proj-default-rtdb.firebaseio.com"
    assert fb.get("storage_bucket") == "demo-proj-rat.appspot.com"
    assert fb.get("api_key") == "AIzaSyA-FAKE-KEY-1234567890abcdef"
    assert fb.get("sender_id") == "123456789012"


def test_strings_xml_database_url_domain_endpoint() -> None:
    """databaseURL 走 Endpoint(kind=domain)，让 pipeline 统一建 DOMAIN Lead。"""
    result = _analyzer().analyze(_strings_ctx())
    domains = [ep for ep in result.endpoints if ep.kind == "domain"]
    hosts = {ep.value for ep in domains}
    assert "demo-proj-default-rtdb.firebaseio.com" in hosts
    # 分析器本身不产 DOMAIN Lead（遵循 endpoints 约定，pipeline build_endpoint_leads 统一建）。
    assert not any(lead.category == LeadCategory.DOMAIN for lead in result.leads)


# ---------------------------------------------------------------------------
# google-services.json 源
# ---------------------------------------------------------------------------


def test_google_services_json_parsed() -> None:
    result = _analyzer().analyze(_json_ctx())
    assert result.error is None

    assert result.meta.get("firebase_project_id") == "json-proj-c2"
    fb = result.meta.get("firebase")
    assert isinstance(fb, dict)
    assert fb.get("project_id") == "json-proj-c2"
    assert fb.get("database_url") == "https://json-proj-c2.firebaseio.com"
    assert fb.get("storage_bucket") == "json-proj-c2.appspot.com"
    assert fb.get("api_key") == "AIzaSyB-JSON-KEY-abcdef1234567890"

    lead = _project_id_lead(result)
    assert lead is not None
    assert lead.value == "firebase_project_id=json-proj-c2"


def test_google_services_json_database_url_endpoint() -> None:
    result = _analyzer().analyze(_json_ctx())
    hosts = {ep.value for ep in result.endpoints if ep.kind == "domain"}
    assert "json-proj-c2.firebaseio.com" in hosts


# ---------------------------------------------------------------------------
# 回归护栏：firebaseio.com 域名 advice = 建议调证（不被 infra 误降）
# ---------------------------------------------------------------------------


def test_firebaseio_domain_is_investigate_not_skipped() -> None:
    """firebaseio.com / firebaseapp.com 是 App 自有 C2/数据回传，绝不可当 Google 公共服务降级。"""
    advice, _reason = classify_domain("demo-proj-default-rtdb.firebaseio.com")
    assert advice == ADVICE_INVESTIGATE
    advice2, _ = classify_domain("demo-proj.firebaseapp.com")
    assert advice2 == ADVICE_INVESTIGATE


# ---------------------------------------------------------------------------
# 错误韧性 / 空输入
# ---------------------------------------------------------------------------


def test_empty_context_clean_return() -> None:
    result = _analyzer().analyze(FakeContext())
    assert result.error is None
    assert result.leads == []
    assert result.endpoints == []
    assert "firebase_project_id" not in result.meta


def test_malformed_json_does_not_crash() -> None:
    ctx = FakeContext(files={"assets/google-services.json": b"{not valid json,,,"})
    result = _analyzer().analyze(ctx)
    assert result.error is None
    assert result.leads == []
    assert "firebase_project_id" not in result.meta


def test_no_firebase_config_empty_output() -> None:
    """有 strings.xml 但无任何 firebase 键 → 不产 project_id lead，不写 meta。"""
    strings = (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        "<resources>\n"
        '  <string name="app_name">记账</string>\n'
        '  <string name="UMENG_APPKEY">5f0a1b2c3d4e</string>\n'
        "</resources>\n"
    )
    ctx = FakeContext(files={"res/values/strings.xml": strings.encode("utf-8")})
    result = _analyzer().analyze(ctx)
    assert result.error is None
    assert _project_id_lead(result) is None
    assert "firebase_project_id" not in result.meta


def test_malformed_strings_xml_does_not_crash() -> None:
    ctx = FakeContext(files={"res/values/strings.xml": b"<resources><broken"})
    result = _analyzer().analyze(ctx)
    assert result.error is None
    assert result.leads == []


def test_firebase_extracted_from_compiled_resources_arsc() -> None:
    """编译后 APK 仅含 resources.arsc（无明文 strings.xml / google-services.json）仍须检出 Firebase 线索与端点。"""
    from tests.test_arsc_strings import _build_arsc, _build_type_chunk

    key_strings = [
        "firebase_database_url",
        "project_id",
        "google_api_key",
        "google_storage_bucket",
    ]
    global_strings = [
        "https://arsc-proj-default-rtdb.example.test",
        "arsc-proj-001",
        "SYNTH-ARSC-API-KEY-123456",
        "arsc-proj-001.example.test",
    ]
    type_chunk = _build_type_chunk(
        type_id=1,
        entries=[
            (0, 0x03, 0, 0),
            (1, 0x03, 1, 1),
            (2, 0x03, 2, 2),
            (3, 0x03, 3, 3),
        ],
    )
    arsc_bytes = _build_arsc(
        global_strings=global_strings,
        key_strings=key_strings,
        type_chunks=[type_chunk],
    )
    ctx = FakeContext(files={"resources.arsc": arsc_bytes})
    result = _analyzer().analyze(ctx)
    assert result.error is None
    assert result.meta["firebase_project_id"] == "arsc-proj-001"
    lead = _project_id_lead(result)
    assert lead is not None
    assert lead.value == "firebase_project_id=arsc-proj-001"
    assert lead.source_refs
    locs_by_snippet = {ev.snippet: ev.location for ev in lead.source_refs}
    assert locs_by_snippet["firebase project_id=arsc-proj-001"] == "resources.arsc:string/project_id"
    assert locs_by_snippet["firebase api_key=SYNTH-ARSC-API-KEY-123456"] == "resources.arsc:string/google_api_key"
    ep_locs = {ep.value: ep.evidences[0].location for ep in result.endpoints if ep.kind == "domain"}
    assert ep_locs["arsc-proj-default-rtdb.example.test"] == "resources.arsc:string/firebase_database_url"
    assert ep_locs["arsc-proj-001.example.test"] == "resources.arsc:string/google_storage_bucket"


def _build_synthetic_binary_strings_axml(entries: list[tuple[str, str]]) -> bytes:
    """构造带真实 0x0001 字符串池、0x0102 START、0x0104 CDATA 文本块与 0x0103 END 的二进制 AXML。"""
    import struct
    from tests.test_arsc_strings import _build_string_pool

    strings = ["resources", "string", "name"]
    str_idx = {s: i for i, s in enumerate(strings)}

    def _intern(val: str) -> int:
        if val not in str_idx:
            str_idx[val] = len(strings)
            strings.append(val)
        return str_idx[val]

    entry_indices = [(_intern(k), _intern(v)) for k, v in entries]
    pool = _build_string_pool(strings, utf8=True)
    no_idx = 0xFFFFFFFF

    def _start_elem(tag_idx: int, attrs: list[tuple[int, int]]) -> bytes:
        hdr_size = 16
        attr_bytes = b"".join(
            struct.pack("<IIIHBBI", no_idx, a_name, a_val, 8, 0, 0x03, a_val)
            for a_name, a_val in attrs
        )
        body = (
            struct.pack("<IIHHHHHH", no_idx, tag_idx, 20, 20, len(attrs), 0, 0, 0)
            + attr_bytes
        )
        return struct.pack("<HHIII", 0x0102, hdr_size, hdr_size + len(body), 1, no_idx) + body

    def _cdata(text_idx: int) -> bytes:
        hdr_size = 16
        body = struct.pack("<IHBBI", text_idx, 8, 0, 0x03, text_idx)
        return struct.pack("<HHIII", 0x0104, hdr_size, hdr_size + len(body), 1, no_idx) + body

    def _end_elem(tag_idx: int) -> bytes:
        hdr_size = 16
        body = struct.pack("<II", no_idx, tag_idx)
        return struct.pack("<HHIII", 0x0103, hdr_size, hdr_size + len(body), 1, no_idx) + body

    chunks = [pool, _start_elem(str_idx["resources"], [])]
    for k_idx, v_idx in entry_indices:
        chunks.append(_start_elem(str_idx["string"], [(str_idx["name"], k_idx)]))
        chunks.append(_cdata(v_idx))
        chunks.append(_end_elem(str_idx["string"]))
    chunks.append(_end_elem(str_idx["resources"]))
    payload = b"".join(chunks)
    return struct.pack("<HHI", 0x0003, 8, 8 + len(payload)) + payload


def test_firebase_extracted_from_binary_axml_strings_xml() -> None:
    """含真实 0x0104 文本块的二进制 AXML strings.xml 须不依赖 monkeypatch 直接解出 Firebase 配置。"""
    binary_xml = _build_synthetic_binary_strings_axml(
        [
            ("project_id", "axml-proj-002"),
            ("firebase_database_url", "https://axml-proj-rtdb.example.test"),
            ("google_storage_bucket", "axml-proj-002.example.test"),
        ]
    )
    ctx = FakeContext(files={"res/values/strings.xml": binary_xml})
    result = _analyzer().analyze(ctx)
    assert result.error is None
    assert result.meta["firebase_project_id"] == "axml-proj-002"
    lead = _project_id_lead(result)
    assert lead is not None
    assert lead.source_refs[0].location == "res/values/strings.xml"
    domains = {ep.value for ep in result.endpoints if ep.kind == "domain"}
    assert "axml-proj-rtdb.example.test" in domains
    assert "axml-proj-002.example.test" in domains
