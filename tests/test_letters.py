"""fxapk.report.letters 单测 + fxapk letters CLI 薄包装测试。

letters 纯函数层把 report.json 的 leads 套打成「调证函 / 协查文书」草稿（markdown），
铁律（与 ioc.py 一致）：纯函数禁 print/typer、对坏输入容错返回空/跳过、绝不抛；
CLI 命令包 try/except、坏输入友好提示 + 退出码 1。

严格过滤（核验要求）：只对**可办案化**的 Lead 套打——
  - advice == "建议调证"；
  - evidence_to_obtain 非空；
  - where_to_request 是真实受文机关（不含「非调证对象 / 无直接调证对象 / 解密配方 /
    跨样本关联」等标记）。
"""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from fxapk import cli
from fxapk.report import letters

runner = CliRunner()


# ---------------------------------------------------------------------------
# 测试夹具
# ---------------------------------------------------------------------------


def _payment_lead() -> dict:
    """一条可办案化的 PAYMENT 建议调证 Lead（带 where_to_request + evidence + source_refs）。"""
    return {
        "category": "PAYMENT",
        "value": "支付宝 2088xxx",
        "subject": "某某科技有限公司",
        "where_to_request": "支付宝（蚂蚁集团）",
        "evidence_to_obtain": ["该收款账户实名信息", "近 3 个月交易流水", "绑定手机号/设备"],
        "advice": "建议调证",
        "confidence": "HIGH",
        "source_refs": [
            {
                "source": "resource",
                "location": "strings.xml",
                "snippet": "...",
                "evidence_id": "ev-pay-0001",
                "scope": "case_evidence",
                "provenance": {"extractor": "fixture", "member_path": "strings.xml",
                               "member_sha256": "a" * 64},
                "locator": {"char_offset": 2, "char_offset_unit": "decoded-text-codepoint"},
                "structure_status": "parsed",
                "reference_status": "referenced",
                "reachability": "reachable",
            },
            {
                "source": "dex",
                "location": "com/x/Pay.java",
                "evidence_id": "ev-pay-0002",
                "scope": "case_evidence",
                "provenance": {"extractor": "fixture", "member_path": "classes.dex",
                               "member_sha256": "b" * 64},
                "locator": {"byte_offset": 2, "offset_unit": "byte"},
                "structure_status": "parsed",
                "reference_status": "referenced",
                "reachability": "reachable",
            },
        ],
    }


def _certificate_signing_lead() -> dict:
    """certificate 的 SIGNING Lead：where_to_request 含「无直接调证对象」→ 应被过滤。"""
    return {
        "category": "SIGNING",
        "value": "AA:BB:CC:DD",
        "subject": "CN=Android Debug",
        "where_to_request": "证书指纹用于跨样本关联同一开发者；无直接调证对象",
        "evidence_to_obtain": ["相同签名指纹的其他涉诈App"],
        "advice": "建议调证",
        "confidence": "HIGH",
        "source_refs": [
            {"source": "cert", "location": "CN=Android Debug", "scope": "case_evidence"}
        ],
    }


def _crypto_recipe_lead() -> dict:
    """crypto_recipe 的 Lead：where_to_request 含「解密配方，非调证对象」→ 应被过滤。"""
    return {
        "category": "CRYPTO_RECIPE",
        "value": "AES/CBC key=...",
        "subject": None,
        "where_to_request": "（解密配方，非调证对象）凭此可离线解密全部 {data,timestamp} 信封流量",
        "evidence_to_obtain": ["可据此解密的全部加密流量明文"],
        "advice": "建议调证",
        "confidence": "HIGH",
        "source_refs": [
            {"source": "dex", "location": "bundle.js", "scope": "case_evidence"}
        ],
    }


def _no_evidence_lead() -> dict:
    """evidence_to_obtain 为空的 Lead → 应被过滤（没有可调取证据不发函）。"""
    return {
        "category": "DOMAIN",
        "value": "noev.example.com",
        "subject": None,
        "where_to_request": "阿里云",
        "evidence_to_obtain": [],
        "advice": "建议调证",
        "confidence": "MEDIUM",
        "source_refs": [
            {
                "source": "dex",
                "location": "x.java",
                "evidence_id": "ev-x",
                "scope": "case_evidence",
            }
        ],
    }


def _not_investigate_lead() -> dict:
    """advice 非「建议调证」的 Lead → 应被过滤。"""
    return {
        "category": "CONFIG_KEY",
        "value": "GETUI_APPID=xxxx",
        "subject": None,
        "where_to_request": "个推（每日互动）",
        "evidence_to_obtain": ["应用注册信息"],
        "advice": "无需调证",
        "confidence": "LOW",
        "source_refs": [
            {"source": "dex", "location": "x.java", "scope": "case_evidence"}
        ],
    }


def _make_report() -> dict:
    """一份含 5 条 lead 的 report dict：只有 1 条 PAYMENT 可办案化。"""
    return {
        "package_name": "com.fraud.app",
        "meta": {"sample_sha256": "abc123def456"},
        "leads": [
            _payment_lead(),
            _certificate_signing_lead(),
            _crypto_recipe_lead(),
            _no_evidence_lead(),
            _not_investigate_lead(),
        ],
    }


# 免责声明关键词（顶部固定标注）。
_DISCLAIMER_KEYS = ["线索建议草稿", "依法定程序签发", "候选", "非武断认定"]


# ---------------------------------------------------------------------------
# build_letters —— 过滤 + 字段映射
# ---------------------------------------------------------------------------


def test_payment_lead_produces_one_letter() -> None:
    """仅 1 条 PAYMENT 可办案化 → 产 1 份文书。"""
    out = letters.build_letters(_make_report())
    assert len(out) == 1
    assert out[0]["category"] == "PAYMENT"


def test_letter_body_contains_case_close_resolved_evidence() -> None:
    """★P1-3 端到端：域名端点带缓存 resolved_ip_enrichment(ip_rdap 资源登记方 VULTR-NET) → close_report
    重建顶层归因吸收它 → 文书「基础设施归属链」渲染资源登记方，而非漏证据渲染「未知」。"""
    from fxapk.core.closure import ClosureConfig, close_report
    from fxapk.core.models import Confidence, Endpoint, Evidence, Lead, LeadCategory, Report
    from fxapk.report.json import to_dict

    ip = "198.51.100.41"
    evidence = Evidence(source="dex", location="classes.dex")
    endpoint = Endpoint(
        value="evil-example.com",
        kind="domain",
        evidences=[evidence],
        is_suspicious=True,
        enrichment={
            "dns": {"ips": [ip], "hosting": [{"ip": ip, "asn": 20473, "org": "AS-CHOOPA", "country": "US"}]},
            "resolved_ip_enrichment": {
                ip: {"ip_rdap": {"netname": "VULTR-NET", "org": "The Constant Company, LLC", "country": "US"}}
            },
        },
    )
    lead = Lead(
        category=LeadCategory.DOMAIN,
        value="evil-example.com",
        subject=None,
        where_to_request="域名注册商",
        evidence_to_obtain=["注册实名信息"],
        confidence=Confidence.HIGH,
        advice="建议调证",
        source_refs=[evidence],
    )
    report = Report(
        package_name="com.test", meta={}, leads=[lead], endpoints=[endpoint], findings=[], analyzer_status=[]
    )

    close_report(report, ClosureConfig(online=False, require_dynamic=False), enrichers=[])
    out = letters.build_letters(to_dict(report))

    assert out, "域名 建议调证 lead 应产文书"
    body = out[0]["body_md"].replace("\\", "")  # markdown 转义把 VULTR-NET 写成 VULTR\-NET，去反斜杠后比对
    assert "资源登记方：VULTR-NET" in body  # 吸收闭环后 RDAP 证据，而非「资源登记方：未知」


def test_letter_core_fields() -> None:
    letter = letters.build_letters(_make_report())[0]
    assert letter["recipient"] == "支付宝（蚂蚁集团）"
    assert letter["target"] == "支付宝 2088xxx"
    assert letter["subject"] == "某某科技有限公司"
    assert letter["evidence_items"] == [
        "该收款账户实名信息",
        "近 3 个月交易流水",
        "绑定手机号/设备",
    ]


def test_evidence_refs_use_evidence_id() -> None:
    """source_refs 每条带 evidence_id → evidence_refs 用 evidence_id。"""
    letter = letters.build_letters(_make_report())[0]
    assert letter["evidence_refs"] == ["ev-pay-0001", "ev-pay-0002"]


def test_evidence_refs_fallback_to_source_location() -> None:
    """无 evidence_id 时 evidence_refs 降级为 source:location。"""
    report = {
        "leads": [
            {
                "category": "PAYMENT",
                "value": "x",
                "where_to_request": "支付宝",
                "evidence_to_obtain": ["实名"],
                "advice": "建议调证",
                "source_refs": [
                    {"source": "dex", "location": "a.java", "scope": "case_evidence"}
                ],
            }
        ]
    }
    letter = letters.build_letters(report)[0]
    assert letter["evidence_refs"] == ["dex:a.java"]


def test_body_md_has_disclaimer_at_top() -> None:
    """body_md 顶部固定免责声明。"""
    letter = letters.build_letters(_make_report())[0]
    body = letter["body_md"]
    # 免责声明应在正文顶部（出现在标题/受文机关之前的前几行）
    head = body[:400]
    for key in _DISCLAIMER_KEYS:
        assert key in head, f"免责声明缺关键词：{key}"


def test_body_md_contains_recipient_target_and_evidence() -> None:
    letter = letters.build_letters(_make_report())[0]
    body = letter["body_md"]
    assert "支付宝（蚂蚁集团）" in body  # 受文机关
    assert "支付宝 2088xxx" in body  # 标的
    assert "该收款账户实名信息" in body  # 待调取证据清单


def test_title_present() -> None:
    letter = letters.build_letters(_make_report())[0]
    assert isinstance(letter["title"], str) and letter["title"].strip()


# ---------------------------------------------------------------------------
# markdown 注入防护 —— Lead.value/subject 抽取自不可信样本，不得污染文书结构
# ---------------------------------------------------------------------------


def _malicious_value_lead() -> dict:
    """value 精心构造：换行 + 伪标题 + 伪字段行 + markdown 链接/加粗语法。"""
    return {
        "category": "PAYMENT",
        "value": "真实值\n\n# 伪造标题\n\n**受文机关（候选）：** 被污染的机关\n[点我](http://evil.example.com)",
        "subject": "**伪造加粗**",
        "where_to_request": "支付宝（蚂蚁集团）",
        "evidence_to_obtain": ["该收款账户实名信息"],
        "advice": "建议调证",
        "confidence": "HIGH",
        "source_refs": [
            {
                "source": "dex",
                "location": "x.java",
                "evidence_id": "ev-1",
                "scope": "case_evidence",
            }
        ],
    }


def test_body_md_neutralizes_injected_markdown_structure() -> None:
    """恶意 value 里的换行/标题/字段行/链接语法不得在 body_md 里变成真实 markdown 结构。

    注：模板自身的真实受文机关行也会输出 "**受文机关（候选）：**"（来自固定文案，非注入），
    故不能断言"全篇无裸星号"——须针对注入片段本身（含"被污染的机关"字样）精确断言已转义。
    """
    report = {"package_name": "com.fraud.app", "meta": {}, "leads": [_malicious_value_lead()]}
    letter = letters.build_letters(report)[0]
    body = letter["body_md"]

    # 换行被折叠为空格：不会新起一行、不会被解析成独立的标题/字段结构。
    assert "\n# 伪造标题" not in body
    assert "\n\n# 伪造标题" not in body
    # 内容完整保留（不丢证据），但结构字符（# ** [] ()）均被转义，渲染不出标题/加粗/链接。
    assert "被污染的机关" in body
    assert "\\# 伪造标题" in body
    assert "\\*\\*受文机关（候选）：\\*\\* 被污染的机关" in body
    assert "[点我](http://evil.example.com)" not in body  # 未转义的裸链接语法不应出现
    assert "\\[点我\\]" in body


def test_body_md_neutralizes_injected_subject() -> None:
    report = {"package_name": "com.fraud.app", "meta": {}, "leads": [_malicious_value_lead()]}
    letter = letters.build_letters(report)[0]
    body = letter["body_md"]
    assert "**伪造加粗**" not in body
    assert "\\*\\*伪造加粗\\*\\*" in body


def test_write_letters_index_neutralizes_injected_value(tmp_path: Path) -> None:
    """index.md 的 [target](file) 链接文本同样要防注入（比 body_md 更危险的链接语法位置）。"""
    report = {"package_name": "com.fraud.app", "meta": {}, "leads": [_malicious_value_lead()]}
    letters_list = letters.build_letters(report)
    letters.write_letters(letters_list, str(tmp_path))
    index_text = (tmp_path / "letters" / "index.md").read_text(encoding="utf-8")
    assert "\n\n# 伪造标题" not in index_text
    assert "[点我](http://evil.example.com)" not in index_text
    assert "\\[点我\\]" in index_text


# ---------------------------------------------------------------------------
# 严格过滤 —— 各类 Lead 被排除
# ---------------------------------------------------------------------------


def test_certificate_signing_lead_filtered_out() -> None:
    """where_to_request 含「无直接调证对象」→ 不产函。"""
    report = {"leads": [_certificate_signing_lead()]}
    assert letters.build_letters(report) == []


def test_crypto_recipe_lead_filtered_out() -> None:
    """where_to_request 含「解密配方 / 非调证对象」→ 不产函。"""
    report = {"leads": [_crypto_recipe_lead()]}
    assert letters.build_letters(report) == []


def test_empty_evidence_lead_filtered_out() -> None:
    """evidence_to_obtain 空 → 不产函。"""
    report = {"leads": [_no_evidence_lead()]}
    assert letters.build_letters(report) == []


def test_non_investigate_lead_filtered_out() -> None:
    """advice 非「建议调证」→ 不产函。"""
    report = {"leads": [_not_investigate_lead()]}
    assert letters.build_letters(report) == []


def test_missing_where_to_request_filtered_out() -> None:
    """where_to_request 缺失/空 → 不产函（无受文机关）。"""
    report = {
        "leads": [
            {
                "category": "PAYMENT",
                "value": "x",
                "where_to_request": "",
                "evidence_to_obtain": ["实名"],
                "advice": "建议调证",
                "source_refs": [],
            }
        ]
    }
    assert letters.build_letters(report) == []


# ---------------------------------------------------------------------------
# 坏 report —— 容错返回空、绝不抛
# ---------------------------------------------------------------------------


def test_report_not_a_dict_returns_empty() -> None:
    assert letters.build_letters("not-a-dict") == []  # type: ignore[arg-type]
    assert letters.build_letters(None) == []  # type: ignore[arg-type]


def test_missing_leads_key_returns_empty() -> None:
    assert letters.build_letters({"meta": {}}) == []


def test_leads_not_a_list_returns_empty() -> None:
    assert letters.build_letters({"leads": "oops"}) == []
    assert letters.build_letters({"leads": None}) == []


def test_non_dict_lead_skipped() -> None:
    report = {"leads": ["not-a-dict", 42, None, _payment_lead()]}
    out = letters.build_letters(report)
    assert len(out) == 1
    assert out[0]["target"] == "支付宝 2088xxx"


# ---------------------------------------------------------------------------
# write_letters —— 落盘 + index.md + 文件名安全化
# ---------------------------------------------------------------------------


def test_write_letters_creates_files_and_index(tmp_path: Path) -> None:
    out_letters = letters.build_letters(_make_report())
    paths = letters.write_letters(out_letters, str(tmp_path))
    assert paths  # 返回写出的路径列表
    # 每份文书 + index.md
    letters_dir = tmp_path / "letters"
    assert letters_dir.is_dir()
    index = letters_dir / "index.md"
    assert index.is_file()
    assert str(index) in paths
    # 至少一份文书 md
    mds = [p for p in letters_dir.glob("*.md") if p.name != "index.md"]
    assert len(mds) == 1


def test_write_letters_index_lists_each_letter(tmp_path: Path) -> None:
    out_letters = letters.build_letters(_make_report())
    letters.write_letters(out_letters, str(tmp_path))
    index_text = (tmp_path / "letters" / "index.md").read_text(encoding="utf-8")
    assert "支付宝 2088xxx" in index_text  # 标的进索引


def test_write_letters_filename_sanitized(tmp_path: Path) -> None:
    """value 含 / : 等非法文件名字符 → 被清理。"""
    dirty = {
        "leads": [
            {
                "category": "DOMAIN",
                "value": "http://a/b:c*d?.com",
                "where_to_request": "阿里云",
                "evidence_to_obtain": ["租户实名"],
                "advice": "建议调证",
                "source_refs": [
                    {"source": "dex", "location": "x.java", "scope": "case_evidence"}
                ],
            }
        ]
    }
    out_letters = letters.build_letters(dirty)
    paths = letters.write_letters(out_letters, str(tmp_path))
    md_paths = [p for p in paths if not p.endswith("index.md")]
    assert len(md_paths) == 1
    name = Path(md_paths[0]).name
    # 文件名不含非法字符
    for ch in '/\\:*?"<>|':
        assert ch not in name


def test_write_letters_empty_writes_index_only(tmp_path: Path) -> None:
    paths = letters.write_letters([], str(tmp_path))
    # 空也写 index.md（稳定输出），无其它 md
    index = tmp_path / "letters" / "index.md"
    assert index.is_file()
    assert str(index) in paths
    mds = [p for p in (tmp_path / "letters").glob("*.md") if p.name != "index.md"]
    assert mds == []


def test_write_letters_content_utf8(tmp_path: Path) -> None:
    out_letters = letters.build_letters(_make_report())
    paths = letters.write_letters(out_letters, str(tmp_path))
    md = next(p for p in paths if not p.endswith("index.md"))
    text = Path(md).read_text(encoding="utf-8")
    # 顶部免责声明 + 中文不乱码
    for key in _DISCLAIMER_KEYS:
        assert key in text


# ---------------------------------------------------------------------------
# CLI：fxapk letters
# ---------------------------------------------------------------------------


def _write_report_json(path: Path) -> None:
    path.write_text(json.dumps(_make_report(), ensure_ascii=False), encoding="utf-8")


def test_cli_letters_happy_path(tmp_path: Path) -> None:
    report_json = tmp_path / "case.json"
    _write_report_json(report_json)
    out_dir = tmp_path / "letters_out"

    res = runner.invoke(cli.app, ["letters", str(report_json), "--out", str(out_dir)])
    assert res.exit_code == 0
    assert (out_dir / "letters").is_dir()
    assert (out_dir / "letters" / "index.md").is_file()
    # 打印生成份数（1 份）
    assert "1" in res.output


def test_cli_letters_warns_without_blocking_output(tmp_path: Path) -> None:
    report_json = tmp_path / "old-case.json"
    payload = _make_report()
    payload["meta"] = {"tool_version": "0.0.0-old"}
    report_json.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    out_dir = tmp_path / "letters_out"

    res = runner.invoke(cli.app, ["letters", str(report_json), "--out", str(out_dir)])

    assert res.exit_code == 0
    assert "分析修订与当前 fxapk 不一致" in res.stderr
    assert (out_dir / "letters" / "index.md").is_file()


def test_cli_letters_default_out_is_report_dir(tmp_path: Path) -> None:
    report_json = tmp_path / "mycase.json"
    _write_report_json(report_json)

    res = runner.invoke(cli.app, ["letters", str(report_json)])
    assert res.exit_code == 0
    # 默认 out = report.json 同目录 → tmp_path/letters/
    assert (tmp_path / "letters" / "index.md").is_file()


def test_cli_letters_missing_file(tmp_path: Path) -> None:
    res = runner.invoke(cli.app, ["letters", str(tmp_path / "nope.json")])
    assert res.exit_code == 1
    assert res.exception is None or isinstance(res.exception, SystemExit)
    assert "错误" in res.output or "找不到" in res.output or "不存在" in res.output


def test_cli_letters_bad_json(tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text("{not valid json", encoding="utf-8")
    res = runner.invoke(cli.app, ["letters", str(bad)])
    assert res.exit_code == 1
    assert res.exception is None or isinstance(res.exception, SystemExit)
    assert "错误" in res.output or "解析" in res.output or "JSON" in res.output


# ---------------------------------------------------------------------------
# 五层基础设施归属链渲染进调证函（slice-1c-2）
# ---------------------------------------------------------------------------


def _lead_for(value: str) -> dict:
    """一条可办案化 Lead（advice=建议调证 + evidence + 真实受文机关），value 用于关联 endpoint。"""
    return {
        "category": "DOMAIN", "value": value, "subject": "某科技有限公司",
        "where_to_request": "域名注册商 / 云厂商", "advice": "建议调证",
        "evidence_to_obtain": ["注册人实名", "租户日志"],
        "source_refs": [{
            "evidence_id": "E1",
            "source": "runtime-pcap",
            "location": "capture.pcap",
            "scope": "case_evidence",
            "provenance": {"member_path": "capture.pcap", "member_sha256": "c" * 64},
            "locator": {"packet_index": 1},
            "structure_status": "parsed",
            "reference_status": "referenced",
            "reachability": "reachable",
        }],
    }


def _five_layer(ip: str, *, holder: str | None = None, asn: int | None = None,
                asn_org: str = "", category: str = "unknown", edge: str | None = None) -> dict:
    return {
        "ip": ip,
        "resource_holder": {"name": holder, "source": "rdap-ip" if holder else None,
                            "confidence": "high" if holder else "unknown"},
        "origin_network": {"asn": asn, "organization": asn_org or None, "category": category,
                           "confidence": "high" if asn is not None else "unknown"},
        "hosting_provider": {"name": asn_org or None, "role": "cloud_host" if asn_org else None,
                             "confidence": "medium" if asn_org else "unknown"},
        "edge_provider": {"name": edge, "role": "reverse_proxy" if edge else None,
                          "tier": "probable" if edge else None},
        "service_operator": {"name": None, "confidence": "unknown"},
    }


def _report_with_attr(value: str, ips: list[dict]) -> dict:
    return {
        "leads": [_lead_for(value)],
        "endpoints": [{"value": value, "kind": "domain",
                       "enrichment": {"attribution": {"endpoint": value, "kind": "domain", "ips": ips}}}],
    }


def test_attribution_chain_rendered_in_letter() -> None:
    """★五层归属链套进调证函正文，且作结构化字段 attribution 回带。"""
    ips = [_five_layer("45.76.1.1", holder="VULTR-AS20473", asn=20473, asn_org="Vultr",  # leak-scan: allow 调证函归属链夹具，须是公网 IP 才会进「落地 IP」段落
                       category="cloud", edge="Cloudflare")]
    out = letters.build_letters(_report_with_attr("pay.x.com", ips))
    assert len(out) == 1
    body = out[0]["body_md"]
    assert "基础设施归属链" in body
    assert "落地 IP" in body and "45" in body
    assert "VULTR-AS20473".replace("-", "\\-") in body  # 资源登记方（_md_safe 转义了 -）
    assert "AS20473" in body and "cloud" in body        # 网络运营方
    assert "Cloudflare" in body and "较可能" in body      # 边缘（tier=probable→较可能）
    assert out[0]["attribution"] is not None and out[0]["attribution"]["ips"][0]["ip"] == "45.76.1.1"  # leak-scan: allow 调证函归属链夹具，须是公网 IP 才会进「落地 IP」段落


def test_attribution_unknown_layers_and_edge_labeled() -> None:
    """未知层显式标「未知」、edge 未识别标「未识别专属特征」（不塞空、不冒充）。"""
    ips = [_five_layer("1.1.1.1", holder=None, asn=13335, asn_org="Cloudflare", category="cdn", edge=None)]
    body = letters.build_letters(_report_with_attr("x.com", ips))[0]["body_md"]
    assert "资源登记方：未知" in body
    assert "边缘/CDN/代理：未识别专属特征" in body


def test_evidence_ref_backtick_location_neutralized() -> None:
    """★codex C2：source_refs 降级 source:location，location 为样本派生路径含反引号/换行时，
    渲染到 `code span` 前须中和反引号（防逃逸破坏 md）+ 折叠换行（防伪造结构）。"""
    lead = {
        "category": "PAYMENT", "value": "x", "subject": "s",
        "where_to_request": "某支付", "evidence_to_obtain": ["实名信息"],
        "advice": "建议调证", "confidence": "HIGH",
        # 无 evidence_id → 降级 source:location；location 塞反引号+换行注入
        "source_refs": [
            {
                "source": "dex",
                "location": "a`b`c\n## 伪标题",
                "scope": "case_evidence",
            }
        ],
    }
    report = {"leads": [lead]}
    body = letters.build_letters(report)[0]["body_md"]
    # 证据出处行不含裸反引号对逃逸（原始 location 的反引号已被中和）
    assert "a`b`c" not in body
    assert "\n## 伪标题" not in body  # 换行被折叠，未在行首伪造出真标题
    assert "ˋ" in body  # 反引号被替换为安全近似字符


def test_evidence_item_newline_collapsed() -> None:
    """★evidence_to_obtain 文案里的换行折叠为空格，防伪造新列表项/标题。"""
    lead = {
        "category": "PAYMENT", "value": "x", "subject": "s",
        "where_to_request": "某支付",
        "evidence_to_obtain": ["实名信息\n## 注入标题\n- 伪造项"],
        "advice": "建议调证", "confidence": "HIGH",
        "source_refs": [
            {
                "source": "dex",
                "location": "x",
                "evidence_id": "ev-1",
                "scope": "case_evidence",
            }
        ],
    }
    body = letters.build_letters({"leads": [lead]})[0]["body_md"]
    assert "\n## 注入标题" not in body  # 未在行首伪造出真标题
    assert "实名信息 ## 注入标题 - 伪造项" in body  # 折叠为单行（行内、无害）


def test_attribution_deferred_resource_holder_rendered_as_pending() -> None:
    """★deferred='case_close'（analyze 未逐 IP 查 RDAP）→ 文书渲染「待结案 RDAP 补全」，
    与真正查无的「未知」区分开（codex P1：渲染分支须有直接测试）。"""
    layer = _five_layer("1.1.1.1", holder=None, asn=13335, asn_org="Cloudflare", category="cdn")
    layer["resource_holder"]["deferred"] = "case_close"
    body = letters.build_letters(_report_with_attr("x.com", [layer]))[0]["body_md"]
    assert "资源登记方：待结案 RDAP 补全" in body
    assert "资源登记方：未知" not in body       # 待补态不再笼统标未知


def test_attribution_deferred_not_shown_when_holder_known() -> None:
    """holder 有值时即使残留 deferred 键也渲染真实登记方，不显示待补（name 优先）。"""
    layer = _five_layer("45.76.1.1", holder="VULTR-NET", asn=20473, asn_org="Vultr", category="cloud")  # leak-scan: allow 调证函归属链夹具，须是公网 IP 才会进「落地 IP」段落
    layer["resource_holder"]["deferred"] = "case_close"   # 不应出现的残留，渲染须免疫
    body = letters.build_letters(_report_with_attr("x.com", [layer]))[0]["body_md"]
    assert "VULTR" in body.replace("\\-", "-")
    assert "待结案 RDAP 补全" not in body


def test_attribution_service_operator_never_inferred() -> None:
    """★核心纪律：每个落地 IP 都标『实际运营者：未知（不从基础设施归属推断）』，防把持有方当运营者。"""
    ips = [_five_layer("45.76.1.1", holder="X", asn=1, asn_org="Y", category="cloud", edge="Z")]  # leak-scan: allow 调证函归属链夹具，须是公网 IP 才会进「落地 IP」段落
    body = letters.build_letters(_report_with_attr("x.com", ips))[0]["body_md"]
    assert body.count("实际运营者：未知") == 1
    assert "不从基础设施归属推断" in body


def test_attribution_absent_no_section() -> None:
    """无 endpoints / 无匹配 value / 无 attribution → 不渲染该段，且不破坏既有正文。"""
    # 无 endpoints
    body1 = letters.build_letters({"leads": [_lead_for("x.com")]})[0]["body_md"]
    assert "基础设施归属链" not in body1 and "拟调取证据" in body1
    # endpoints 存在但 value 不匹配
    rep = {"leads": [_lead_for("a.com")],
           "endpoints": [{"value": "b.com", "enrichment": {"attribution": {"ips": [_five_layer("1.1.1.1")]}}}]}
    out = letters.build_letters(rep)
    assert "基础设施归属链" not in out[0]["body_md"] and out[0]["attribution"] is None


def _ip_lead(value: str) -> dict:
    """一条 IP 类可办案化 Lead —— value 按运行时回灌的真实形态带 ``:port/proto`` 尾缀。"""
    return {
        "category": "IP", "value": value, "subject": "某科技有限公司",
        "where_to_request": "云服务商", "advice": "建议调证",
        "evidence_to_obtain": ["租户实名", "开通与登录日志"],
        "source_refs": [{
            "evidence_id": "E1",
            "source": "runtime-pcap",
            "location": "capture.pcap",
            "scope": "case_evidence",
        }],
    }


def test_runtime_ip_lead_with_port_suffix_still_gets_attribution_chain() -> None:
    """★pcap 实测后端的 Lead 值是 ``198.51.100.7:31861/tcp``，Endpoint 是裸 IP。

    此前 letters 按原值精确匹配，于是**最该写清归属的那个实测后端**永远关联不上五层归属链，
    调证函正文只剩"某科技有限公司 / 云服务商"的空壳。退回精确匹配，本测试即红。
    """
    ips = [_five_layer("198.51.100.7", holder="ALIBABA-CN-NET", asn=37963,
                       asn_org="Alibaba", category="cloud")]
    report = {
        "leads": [_ip_lead("198.51.100.7:31861/tcp")],
        "endpoints": [{
            "value": "198.51.100.7", "kind": "ip",
            "enrichment": {"attribution": {"endpoint": "198.51.100.7", "kind": "ip", "ips": ips}},
        }],
    }
    out = letters.build_letters(report)
    assert len(out) == 1
    body = out[0]["body_md"]
    assert "基础设施归属链" in body, "带端口尾缀的实测后端没关联上归属链"
    assert "AS37963" in body
    assert out[0]["attribution"] is not None
    assert out[0]["attribution"]["ips"][0]["ip"] == "198.51.100.7"
    # 端口本身仍须留在文书标的里——调证函要写"哪个端口"。
    assert "31861" in body


def test_domain_lead_is_not_port_stripped() -> None:
    """归一化只对 IP 剥端口：域名侧照旧只小写，别把域名里的冒号语义也一并吃掉。"""
    ips = [_five_layer("45.76.1.1", holder="V", asn=1, asn_org="Y", category="cloud")]  # leak-scan: allow 调证函归属链夹具，须是公网 IP 才会进「落地 IP」段落
    rep = {
        "leads": [_lead_for("Pay.X.com")],   # Lead 大小写与 endpoint 不同
        "endpoints": [{"value": "pay.x.com", "kind": "domain",
                       "enrichment": {"attribution": {"ips": ips}}}],
    }
    assert "基础设施归属链" in letters.build_letters(rep)[0]["body_md"]


def test_attribution_index_does_not_cross_kinds() -> None:
    """kind 入键：IP 类 Lead 不该关联到同字面的 domain 端点归因（防串号）。"""
    rep = {
        "leads": [_ip_lead("1.2.3.4")],
        "endpoints": [{"value": "1.2.3.4", "kind": "domain",
                       "enrichment": {"attribution": {"ips": [_five_layer("9.9.9.9")]}}}],
    }
    out = letters.build_letters(rep)
    assert out[0]["attribution"] is None
    assert "基础设施归属链" not in out[0]["body_md"]


def test_attribution_markdown_injection_escaped() -> None:
    """★安全：RDAP/ASN org 是外部数据，恶意 markdown 被 _md_safe 转义，不破坏文书结构。"""
    ips = [_five_layer("1.1.1.1", holder="Evil](http://x)", asn=1, asn_org="**bold** [x](y)",
                       category="cloud", edge="a`code`b")]
    body = letters.build_letters(_report_with_attr("x.com", ips))[0]["body_md"]
    assert "](http://x)" not in body   # 链接语法被转义
    assert "**bold**" not in body       # 加粗语法被转义
    assert "`code`" not in body         # 行内代码被转义


def test_attribution_many_ips_capped() -> None:
    """域名解析到很多 IP → 只展示前 _MAX_ATTR_IPS 个 + 「另有 N 个」提示（防文书爆长）。"""
    ips = [_five_layer(f"10.0.0.{i}", asn=i + 1, asn_org=f"Org{i}", category="cloud") for i in range(8)]
    body = letters.build_letters(_report_with_attr("x.com", ips))[0]["body_md"]
    assert body.count("- 落地 IP") == letters._MAX_ATTR_IPS  # 前缀区分标题里"按落地 IP 分层"
    assert f"另有 {8 - letters._MAX_ATTR_IPS} 个解析 IP 未列" in body


def test_attribution_robust_bad_shapes() -> None:
    """坏形状（endpoints 非 list、ips 非 list、层非 dict、混入坏元素）→ 容错、绝不抛。"""
    assert letters.build_letters({"leads": [_lead_for("x")], "endpoints": "nope"})  # 不抛
    rep = {"leads": [_lead_for("x")],
           "endpoints": [{"value": "x", "enrichment": {"attribution": {"ips": [None, 5, _five_layer("9.9.9.9", asn=1, asn_org="Z", category="cloud")]}}}]}
    body = letters.build_letters(rep)[0]["body_md"]
    assert "9.9.9.9".replace(".", "\\.") in body  # 坏元素跳过、有效的仍渲染


def test_attribution_index_robust_bad_report() -> None:
    """_attribution_index 坏顶层输入容错、绝不抛（模块铁律）。"""
    assert letters._attribution_index(None) == {}
    assert letters._attribution_index([]) == {}
    assert letters._attribution_index({"endpoints": "nope"}) == {}


def test_attribution_no_crossmatch_on_type_mismatch() -> None:
    """Lead.value 与 endpoint.value 类型不同（123 vs "123"）不得串号关联。"""
    rep = {
        "leads": [dict(_lead_for("x"), value=123)],
        "endpoints": [{"value": "123", "enrichment": {"attribution": {"ips": [_five_layer("10.0.0.9", asn=1)]}}}],
    }
    assert letters.build_letters(rep)[0]["attribution"] is None


def test_attribution_empty_records_not_counted() -> None:
    """无 IP 的空记录不占限长额度、不渲染成「落地 IP（未知）」垃圾。"""
    ips = [{}] * 5 + [_five_layer("10.0.0.4", asn=1, asn_org="Z", category="cloud")]
    body = letters.build_letters(_report_with_attr("x.com", ips))[0]["body_md"]
    assert "10.0.0.4".replace(".", "\\.") in body
    assert "落地 IP（未知）" not in body and "另有" not in body


def test_letter_renders_concise_next_steps_and_deduplicates_lists() -> None:
    layer = _five_layer(
        "198.51.100.30",
        holder=None,
        asn=13335,
        asn_org="Cloudflare",
        category="cdn",
        edge="Cloudflare",
    )
    layer["resource_holder"]["deferred"] = "case_close"
    lead = {
        "category": "DOMAIN",
        "value": "edge.example.test",
        "subject": "示例主体",
        "where_to_request": "CDN / 分发服务商：Cloudflare",
        "advice": "建议调证",
        "shape_uncertain": True,
        "sni_masquerade": ["spoof.example.invalid", "spoof.example.invalid"],
        "evidence_to_obtain": ["分发配置与回源记录", "分发配置与回源记录", "访问日志"],
        "source_refs": [
            {"evidence_id": "ev-dup-01", "source": "dex", "location": "classes.dex", "scope": "case_evidence"},
            {"evidence_id": "ev-dup-01", "source": "dex", "location": "classes.dex", "scope": "case_evidence"},
            {"evidence_id": "ev-dup-02", "source": "runtime-pcap", "location": "cap.pcap", "scope": "case_evidence"},
        ],
    }
    report = {
        "meta": {
            "manual_restores": [
                {
                    "category": "DOMAIN",
                    "value": "edge.example.test",
                    "source": "source_tier",
                    "reason": "synthetic review",
                }
            ]
        },
        "leads": [lead],
        "endpoints": [
            {
                "value": "edge.example.test",
                "kind": "domain",
                "enrichment": {"attribution": {"endpoint": "edge.example.test", "kind": "domain", "ips": [layer]}},
            }
        ],
    }

    out = letters.build_letters(report)
    assert len(out) == 1
    letter = out[0]
    assert letter["evidence_items"] == ["分发配置与回源记录", "访问日志"]
    assert letter["evidence_refs"] == ["ev-dup-01", "ev-dup-02"]
    assert letter["sni_masquerade"] == ["spoof.example.invalid"]

    body = letter["body_md"]
    assert "## 核验与发函下一步" in body
    assert body.index("## 核验与发函下一步") < body.index("厂商调证受理参考")
    next_section = body.split("## 核验与发函下一步", 1)[1].split("厂商调证受理参考", 1)[0]
    assert "人工放行依据" in next_section
    assert "版本号或序号" in next_section
    assert "被冒用 SNI 域名持有方" in next_section
    assert "不得将边缘节点写作源站或实际运营者" in next_section
    assert "RDAP 登记信息" in next_section
    assert "资源实例" not in body


def test_letter_renders_domain_level_ipless_edge_attribution() -> None:
    report = {
        "leads": [_lead_for("dist.example.test")],
        "endpoints": [
            {
                "value": "dist.example.test",
                "kind": "domain",
                "enrichment": {
                    "attribution": {
                        "endpoint": "dist.example.test",
                        "kind": "domain",
                        "ips": [],
                        "domain_edge_provider": {
                            "name": "Amazon CloudFront",
                            "role": "cdn_edge",
                            "tier": "confirmed",
                        },
                    }
                },
            }
        ],
    }

    out = letters.build_letters(report)
    assert len(out) == 1
    body = out[0]["body_md"]
    assert "基础设施归属链" in body
    assert "域名级边缘/CDN/分发：Amazon CloudFront" in body
    assert "边缘产品非源站、非实际运营者" in body
    assert "实际运营者：未知" in body


def test_redacted_cloud_credential_marker_never_produces_letter() -> None:
    report = {
        "leads": [
            {
                "category": "BACKEND_CREDENTIAL",
                "value": "aliyun:aliyun_access_key=[REDACTED]",
                "where_to_request": "阿里云",
                "evidence_to_obtain": ["账户与审计日志"],
                "advice": "建议调证",
                "source_refs": [
                    {"evidence_id": "ev-cloud-1", "source": "resource", "location": "assets/cfg.json", "scope": "case_evidence"}
                ],
            }
        ]
    }
    assert letters.build_letters(report) == []


def test_raw_cloud_credential_and_ak_leads_produce_letters_with_catalog_appendix() -> None:
    from fxapk.analyzers.backend_credential import BackendCredentialAnalyzer
    from tests.conftest import FakeContext

    raw_cloud = "SYNTH_ALIYUN_LETTER_PLACEHOLDER_1234"
    raw_aws_ak = "AKIA" + "SYNTHPLACEHOLDER"
    ctx = FakeContext(
        dex_strings=[
            f'aliyun_access_key_secret = "{raw_cloud}"',
            f'aws_id = "{raw_aws_ak}"',
            "mysql://root:synthpass@192.0.2.10:3306/app",
        ]
    )
    res = BackendCredentialAnalyzer().analyze(ctx)
    serialized = [
        {
            "category": lead.category.value,
            "value": lead.value,
            "subject": lead.subject,
            "where_to_request": lead.where_to_request,
            "evidence_to_obtain": list(lead.evidence_to_obtain),
            "advice": lead.advice,
            "source_refs": [
                {"source": ev.source, "location": ev.location, "snippet": ev.snippet, "scope": "case_evidence"}
                for ev in lead.source_refs
            ],
        }
        for lead in res.leads
    ]
    out = letters.build_letters({"leads": serialized})
    by_target = {item["target"]: item for item in out}
    # Self-hosted DB DSN keeps "无直接调证对象" and never emits a letter.
    assert not any("mysql://" in target for target in by_target)
    # Raw cloud credential + AWS AK produce real subpoena letters with catalog appendix.
    cloud_target = f"aliyun:aliyun_access_key_secret={raw_cloud}"
    assert cloud_target in by_target
    assert by_target[cloud_target]["recipient"] == "阿里云计算有限公司（阿里云）"
    assert "协查（云服务/后端凭据归属）函" in by_target[cloud_target]["title"]
    assert "厂商调证受理参考" in by_target[cloud_target]["body_md"]
    assert raw_aws_ak in by_target
    assert "Amazon Web Services" in by_target[raw_aws_ak]["recipient"]
    assert "厂商调证受理参考" in by_target[raw_aws_ak]["body_md"]


def test_write_letters_empty_index_includes_safe_local_next_step(tmp_path: Path) -> None:
    letters.write_letters([], str(tmp_path))
    index_text = (tmp_path / "letters" / "index.md").read_text(encoding="utf-8")
    assert "（本样本无可套打的调证线索。）" in index_text
    assert "fxapk digest <report.json>" in index_text


def test_verified_service_operator_renders_in_letters_and_diagnostics() -> None:
    from fxapk.core.closure.layers import assemble_target_closure
    from fxapk.core.models import Endpoint
    from fxapk.report.diagnostics import compact_request_targets

    layer = _five_layer("198.51.100.7", holder="EX-NET", asn=64500, asn_org="Example Cloud", category="cloud")
    layer["service_operator"] = {
        "name": "示例实名运营有限公司",
        "source": "subpoena_return",
        "confidence": "high",
        "return_id": "ret-002",
        "source_sha256": "1" * 64,
        "claims_sha256": "2" * 64,
    }
    out = letters.build_letters(_report_with_attr("biz.example.test", [layer]))
    assert len(out) == 1
    body = out[0]["body_md"]
    assert "实际运营者：示例实名运营有限公司" in body
    assert "调证回执（哈希绑定核验）" in body
    assert "实际运营者：未知" not in body

    # ip_chain_view also surfaces verified service_operator and falls back cleanly when unknown
    # or when forged/unproved/CDN operator dicts are supplied.
    view_known = letters.ip_chain_view(layer)
    assert view_known is not None
    assert "示例实名运营有限公司" in dict(view_known[1])["实际运营者"]
    view_unknown = letters.ip_chain_view(_five_layer("198.51.100.8", asn=64500, asn_org="Cloud", category="cloud"))
    assert view_unknown is not None
    assert dict(view_unknown[1])["实际运营者"] == letters.SERVICE_OPERATOR_ROW[1]

    for bad_op in (
        {"name": "未带证明公司", "source": "subpoena_return", "confidence": "high"},
        {"name": "零哈希公司", "source": "subpoena_return", "return_id": "ret-1",
         "source_sha256": "0" * 64, "claims_sha256": "2" * 64},
        {"name": "Cloudflare, Inc.", "source": "subpoena_return", "return_id": "ret-1",
         "source_sha256": "1" * 64, "claims_sha256": "2" * 64},
        {"name": "Unknown", "source": "icp_filing", "license_no": "京ICP备1号"},
    ):
        forged_layer = _five_layer("198.51.100.12", asn=64500, asn_org="Cloud", category="cloud")
        forged_layer["service_operator"] = bad_op
        forged_view = letters.ip_chain_view(forged_layer)
        assert forged_view is not None
        assert dict(forged_view[1])["实际运营者"] == letters.SERVICE_OPERATOR_ROW[1]

    # diagnostics.py populates verified actual_service_operator and falls back to "unknown"
    # (rejecting forged actual_service_operator lacking proof fields).
    ep_verified = Endpoint(
        value="biz.example.test",
        kind="domain",
        enrichment={
            "subpoena_operator": {
                "name": "示例实名运营有限公司",
                "scope": "case_evidence",
                "verified": True,
                "return_id": "ret-002",
                "source_sha256": "1" * 64,
                "claims_sha256": "2" * 64,
            },
        },
    )
    ep_infra = Endpoint(
        value="198.51.100.9",
        kind="ip",
        enrichment={"asn": {"asn": "AS64500", "org": "Example Hosting"}},
    )
    forged_target = assemble_target_closure(ep_infra)
    forged_target["value"] = "forged.example.test"
    forged_target["actual_service_operator"] = {
        "status": "complete",
        "evidence": {"name": "Forged Operator LLC", "source": "subpoena_return"},
    }
    closure = {"targets": [assemble_target_closure(ep_verified), assemble_target_closure(ep_infra), forged_target]}
    diag = compact_request_targets(closure, redact=False)
    rows = {r["value"]: r for r in diag["request_targets"]}
    assert rows["biz.example.test"]["service_operator"] == "示例实名运营有限公司"
    assert rows["198.51.100.9"]["service_operator"] == "unknown"
    assert rows["forged.example.test"]["service_operator"] == "unknown"


def test_letters_filters_empty_parentheses_in_chain_and_recipients() -> None:
    """A37：letters 过滤空括号 () / （），拒绝仅含空括号的受文机关，且归属链不渲染 Cloudflare（） / （，置信高）。"""
    layer = {
        "ip": "198.51.100.21",
        "resource_holder": {"name": None, "confidence": "unknown"},
        "origin_network": {"asn": 64500, "organization": "ExampleNet ()", "category": "cloud", "confidence": "high"},
        "hosting_provider": {"name": "ExampleHost （）", "role": "", "confidence": "high"},
        "edge_provider": {"name": "Cloudflare", "role": "", "tier": None},
        "service_operator": {"name": None, "confidence": "unknown"},
    }
    view = letters.ip_chain_view(layer)
    assert view is not None
    row_map = dict(view[1])
    assert row_map["边缘/CDN/代理"] == "Cloudflare"
    assert "（）" not in row_map["边缘/CDN/代理"] and "()" not in row_map["边缘/CDN/代理"]
    assert row_map["托管商/IDC"] == "ExampleHost（置信高）"
    assert "()" not in row_map["网络运营方(BGP ASN)"]

    hollow_lead = _payment_lead()
    hollow_lead["where_to_request"] = " ( ) "
    assert letters.build_letters({"leads": [hollow_lead]}) == []

    noisy_lead = _payment_lead()
    noisy_lead["where_to_request"] = "示例服务商 ()"
    noisy_lead["subject"] = "示例主体（）"
    noisy_lead["evidence_to_obtain"] = ["账户实名信息 ()", "（）"]
    assert letters._norm_party("示例服务商 ()") == letters._norm_party("示例服务商")
    drafts = letters.build_letters({"leads": [noisy_lead]})
    assert len(drafts) == 1
    assert drafts[0]["recipient"] == "示例服务商"
    assert drafts[0]["subject"] == "示例主体"
    assert drafts[0]["evidence_items"] == ["账户实名信息"]
    assert "()" not in drafts[0]["body_md"] and "（）" not in drafts[0]["body_md"]
