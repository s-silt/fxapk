"""HTML 报告出口的三个信号：五层归属链 / 形态存疑 / SNI 伪装。

★为什么单独一个文件：这三条信号此前**只在 letters 出口存在**，主报告模板 0 命中。
  人先读报告做研判、再决定要不要走文书出口——警示到文书阶段才出现，研判已经做完了。
  ``Lead.shape_uncertain`` / ``Lead.sni_masquerade`` 的字段注释明写：这两个字段
  存在的唯一意义就是让下游出口能看见它，而"假定下游会去翻"已经栽过两次。
  故本文件的断言全部是**出口级**的：渲染真 HTML，断言字句真的出现在产物里。

夹具地址一律用文档保留段（``198.51.100.0/24`` / ``example.com``）与合成组织名。
"""

from __future__ import annotations

import pytest

from fxapk.core import infra
from fxapk.core.models import (
    Confidence,
    Endpoint,
    Lead,
    LeadCategory,
    Report,
)
from fxapk.core.visibility import assess
from fxapk.report import html as report_html
from fxapk.report import letters

# 两个落地 IP：第一个五层齐全（且 org 里埋了 HTML 注入载荷），第二个只有 deferred。
_ATTRIBUTION = {
    "ips": [
        {
            "ip": "198.51.100.7",
            "resource_holder": {"name": "SYNTH-HOLDER-A", "source": "RDAP", "confidence": "high"},
            "origin_network": {
                "asn": 64500,
                "organization": "SYNTH-NET<img src=x onerror=alert(1)>",
                "category": "hosting",
                "confidence": "medium",
            },
            "hosting_provider": {"name": "SYNTH-IDC", "role": "idc", "confidence": "medium"},
            "edge_provider": {"name": "SYNTH-EDGE", "role": "cdn", "tier": "probable"},
        },
        {"ip": "198.51.100.8", "resource_holder": {"deferred": "case_close"}},
    ]
}


def _report(leads: list[Lead], endpoints: list[Endpoint] | None = None) -> Report:
    return Report(
        package_name="com.synthetic.test",
        meta={},
        leads=leads,
        endpoints=endpoints if endpoints is not None else [],
        findings=[],
        analyzer_status=[],
    )


def _ip_lead(value: str, **kw: object) -> Lead:
    kw.setdefault("advice", infra.ADVICE_INVESTIGATE)
    kw.setdefault("confidence", Confidence.HIGH)
    return Lead(category=LeadCategory.IP, value=value, **kw)  # type: ignore[arg-type]


def _render_with_attribution(lead_value: str) -> str:
    """渲染一份「Lead 值为 lead_value + 裸 IP 端点带五层归因」的报告。"""
    return report_html.render_to_string(
        _report(
            [_ip_lead(lead_value)],
            [Endpoint(value="198.51.100.7", kind="ip", enrichment={"attribution": _ATTRIBUTION})],
        )
    )


@pytest.mark.parametrize(("coverage", "dex_visibility"), [
    ({"dex_available": False, "dex_parse_failed": True}, "unavailable"),
    ({"dex_available": True, "main_dex_visibility": {"complete": False}}, "partial"),
])
def test_no_hardening_detection_does_not_imply_static_coverage(
    coverage: dict[str, object], dex_visibility: str,
) -> None:
    report = _report([])
    report.meta.update({"is_hardened": False, **coverage})
    visibility = assess({"meta": report.meta})
    assert visibility["sources"]["dex"]["visibility"] == dex_visibility
    assert "static_endpoint_exhaustive" in visibility["blocked_claims"]
    report.meta["visibility"] = visibility

    out = report_html.render_to_string(report)

    assert 'id="visibility"' in out and "<li>static_endpoint_exhaustive</li>" in out
    assert "未检测到已知加固特征" in out
    assert "静态端点视图较完整" not in out
    assert "这不代表静态端点已查全" in out


def test_no_hardening_detection_caveat_without_visibility_section() -> None:
    report = _report([])
    report.meta["is_hardened"] = False

    out = report_html.render_to_string(report)

    assert 'id="visibility"' not in out
    assert "未检测到已知加固特征。这不代表静态端点已查全。" in out


def test_detected_hardening_keeps_its_own_warning() -> None:
    report = _report([])
    report.meta.update({"is_hardened": True, "packer": "SYNTH-PACKER"})

    out = report_html.render_to_string(report)

    assert "检测到加固：SYNTH-PACKER。静态可见端点可能不完整" in out
    assert "未检测到已知加固特征" not in out


@pytest.mark.parametrize(("why", "retained"), [
    pytest.param(1, "", id="number"),
    pytest.param("synthetic-private-why", "", id="text-is-not-a-list"),
    pytest.param(["synthetic good dex reason", {"data": "synthetic-private-why"}],
                 "synthetic good dex reason", id="mixed-list"),
])
def test_html_keeps_observed_sources_when_a_reason_is_malformed(why: object, retained: str) -> None:
    report = _report([])
    report.meta["visibility"] = {
        "sources": {
            "dex": {"visibility": "stub_only", "why": why},
            "java": {"visibility": "partial", "why": ["synthetic good java reason"]},
        },
        "blocked_claims": ["static_endpoint_exhaustive"],
    }

    out = report_html.render_to_string(report)
    section = out.split('id="visibility"', 1)[1].split("</section>", 1)[0]

    assert "可见性字段结构异常；输入完整性未知" in section
    assert "<li>static_endpoint_exhaustive</li>" in section
    assert "<td>stub_only</td>" in section and "<td>partial</td>" in section
    assert section.index("<td>dex</td>") < section.index("<td>java</td>")
    assert "synthetic good java reason" in section
    assert f'<td class="muted">{retained}</td>' in section
    assert "synthetic-private-why" not in section and "s；y；n" not in section


def test_html_preserves_valid_evidence_when_unused_visibility_notes_are_malformed() -> None:
    report = _report([])
    report.meta["visibility"] = {
        "sources": {"dex": {"visibility": "stub_only", "why": ["synthetic dex reason"]}},
        "blocked_claims": ["static_endpoint_exhaustive"],
        "notes": "synthetic-private-note",
    }

    out = report_html.render_to_string(report)

    assert "可见性字段结构异常；输入完整性未知" in out
    assert "<li>static_endpoint_exhaustive</li>" in out
    assert "<td>stub_only</td>" in out and "synthetic dex reason" in out
    assert "synthetic-private-note" not in out


def test_html_keeps_legacy_scalar_status_and_optional_reasons() -> None:
    report = _report([])
    report.meta["visibility"] = {
        "sources": {
            "dex": "stub_only", "java": {"visibility": "partial", "why": False},
            "resource": {"visibility": "unknown"},
        },
    }

    out = report_html.render_to_string(report)

    assert "可见性字段结构异常；输入完整性未知" not in out
    assert "<td>stub_only</td>" in out and "<td>partial</td>" in out and "<td>unknown</td>" in out


@pytest.mark.parametrize("status", [
    "complete", "partial", "stub_only", "opaque", "unavailable", "unknown", "timeout", "failed",
])
def test_html_preserves_canonical_visibility_levels_in_both_source_shapes(status: str) -> None:
    report = _report([])
    report.meta["visibility"] = {
        "sources": {
            "legacy": status, "mapped": {"visibility": status, "why": ["synthetic observation"]},
        },
        "blocked_claims": ["static_endpoint_exhaustive"],
    }

    out = report_html.render_to_string(report)

    assert "可见性字段结构异常；输入完整性未知" not in out
    assert out.count(f"<td>{status}</td>") == 2
    assert "synthetic observation" in out and "<li>static_endpoint_exhaustive</li>" in out


@pytest.mark.parametrize("status", [
    pytest.param("synthetic-untrusted-visibility-level", id="unrecognized"),
    pytest.param("Complete", id="wrong-case"),
    pytest.param("", id="empty"),
])
def test_html_replaces_noncanonical_visibility_levels_in_both_source_shapes(status: str) -> None:
    report = _report([])
    report.meta["visibility"] = {
        "sources": {
            "legacy": status,
            "mapped": {"visibility": status, "why": ["synthetic observation"]},
            "java": {"visibility": "partial", "why": ["synthetic independent observation"]},
        },
        "blocked_claims": ["static_endpoint_exhaustive"],
    }

    out = report_html.render_to_string(report)

    assert "可见性字段结构异常；输入完整性未知" in out
    assert out.count("<td>unknown</td>") == 2
    assert f"<td>{status}</td>" not in out
    assert "<td>partial</td>" in out and "synthetic independent observation" in out
    assert "synthetic observation" in out and "<li>static_endpoint_exhaustive</li>" in out


# ---------------------------------------------------------------------------
# 五层归属链
# ---------------------------------------------------------------------------


def test_attribution_chain_renders_all_five_layers() -> None:
    out = _render_with_attribution("198.51.100.7")
    assert letters.ATTRIBUTION_CHAIN_HEADING in out
    assert "SYNTH-HOLDER-A（RDAP，置信高）" in out  # resource_holder
    assert "AS64500" in out and "hosting" in out  # origin_network
    assert "SYNTH-IDC" in out  # hosting_provider
    assert "SYNTH-EDGE" in out and "较可能" in out  # edge_provider（tier 中文化）


def test_attribution_heading_warns_against_inferring_operator() -> None:
    """标题必须带「勿据此认定 App 运营者」——把基础设施持有方当运营者是本项目最重的错误。"""
    assert "勿据此认定 App 运营者" in _render_with_attribution("198.51.100.7")


def test_service_operator_unknown_disclaimer_once_per_ip() -> None:
    """★每个落地 IP 下都必须有「实际运营者：未知（不从基础设施归属推断）」，一个不能少。"""
    out = _render_with_attribution("198.51.100.7")
    assert out.count(letters.SERVICE_OPERATOR_ROW[1]) == 2  # 夹具 2 个落地 IP


def test_service_operator_is_never_rendered_as_a_known_party() -> None:
    """五层模型里 service_operator 恒 unknown：产物里不得出现「实际运营者：<某公司>」。"""
    out = _render_with_attribution("198.51.100.7")
    for name in ("SYNTH-HOLDER-A", "SYNTH-IDC", "SYNTH-EDGE"):
        assert f"实际运营者</span>：{name}" not in out


def test_lead_with_port_suffix_still_matches_bare_ip_endpoint() -> None:
    """★运行时回灌的 Lead 形如 ``198.51.100.7:31861/tcp``，端点是裸 IP。

    必须走 infra.match_key 剥端口才关联得上——letters 侧正是在这里栽过：**恰恰是 pcap
    实测到的真后端**（最该写清归属的那个）永远关联不上五层链，正文只剩空壳。
    """
    out = _render_with_attribution("198.51.100.7:31861/tcp")
    assert "SYNTH-HOLDER-A" in out, "带端口尾缀的 Lead 没关联上归属链"


def test_attribution_deferred_is_labeled_explicitly_not_unknown() -> None:
    """analyze 阶段未逐 IP 查 RDAP 时标「待结案补全」，不与真正的「查无登记方」混同。"""
    assert "待结案 RDAP 补全" in _render_with_attribution("198.51.100.7")


def test_attribution_absent_renders_no_chain() -> None:
    """没有五层归因就不该出现归属链块（不造空壳）。"""
    out = report_html.render_to_string(_report([_ip_lead("198.51.100.7")]))
    assert letters.ATTRIBUTION_CHAIN_HEADING not in out


def test_attribution_many_ips_are_capped_with_remainder_note() -> None:
    """CDN 多 IP 不得把报告撑爆：限长与「另有 N 个」口径复用 letters（两出口一致）。"""
    many = {"ips": [{"ip": f"198.51.100.{i}", "resource_holder": {"name": f"H{i}"}} for i in range(9)]}
    out = report_html.render_to_string(
        _report(
            [_ip_lead("198.51.100.0")],
            [Endpoint(value="198.51.100.0", kind="ip", enrichment={"attribution": many})],
        )
    )
    assert out.count(letters.SERVICE_OPERATOR_ROW[1]) == letters._MAX_ATTR_IPS
    assert f"另有 {9 - letters._MAX_ATTR_IPS} 个解析 IP 未列" in out


def test_attribution_index_does_not_cross_kinds() -> None:
    """域名与 IP 字面撞车时不得互相串归因（kind 必须入键）。"""
    out = report_html.render_to_string(
        _report(
            [Lead(category=LeadCategory.DOMAIN, value="198.51.100.7", advice=infra.ADVICE_INVESTIGATE)],
            [Endpoint(value="198.51.100.7", kind="ip", enrichment={"attribution": _ATTRIBUTION})],
        )
    )
    assert "SYNTH-HOLDER-A" not in out


# ---------------------------------------------------------------------------
# 形态存疑
# ---------------------------------------------------------------------------


def test_shape_uncertain_warning_reaches_html_outlet() -> None:
    out = report_html.render_to_string(_report([_ip_lead("10.0.0.1", shape_uncertain=True)]))
    assert "标的形态存疑" in out
    assert "发函前请人工确认该值确系网络地址" in out


def test_shape_uncertain_wording_is_the_same_source_as_letters() -> None:
    """★字句只此一份：报告出口渲染的纯文本必须与 letters 的常量同源。

    退化成两份字面，改了一处忘另一处就是必然（本项目已在 notes→出口 上栽过两次）。
    """
    out = report_html.render_to_string(_report([_ip_lead("10.0.0.1", shape_uncertain=True)]))
    plain = letters.spans_to_plain(letters.SHAPE_UNCERTAIN_WARNING_SPANS)
    # 产物里强调段被 <strong> 切开，故按分段逐段核（每段都必须在）。
    for _kind, text in letters.SHAPE_UNCERTAIN_WARNING_SPANS:
        assert text.strip() in out
    assert plain.startswith("⚠ 标的形态存疑：")


def test_shape_uncertain_not_rendered_when_flag_absent() -> None:
    out = report_html.render_to_string(_report([_ip_lead("198.51.100.7")]))
    assert "标的形态存疑" not in out


def test_shape_uncertain_warning_survives_advice_skip() -> None:
    """★即便 advice 被降到 :data:`infra.ADVICE_SKIP` 档（手编 / 旧产物 round-trip）也必须渲染警示。

    静默丢弃正是这个字段要防的那种出口断裂——弱化展示可以，消失不行。
    """
    out = report_html.render_to_string(
        _report([_ip_lead("10.0.0.1", advice=infra.ADVICE_SKIP, shape_uncertain=True)])
    )
    assert "标的形态存疑" in out


# ---------------------------------------------------------------------------
# SNI 伪装
# ---------------------------------------------------------------------------


def test_sni_masquerade_warning_reaches_html_outlet() -> None:
    out = report_html.render_to_string(
        _report([_ip_lead("198.51.100.7", sni_masquerade=["music.example.com"])])
    )
    assert "的名义握手" in out
    assert "music.example.com" in out
    assert "切勿向其发函" in out, "必须点明别向被冒用域名的持有方发函"


def test_sni_masquerade_says_it_is_aggravating_not_mitigating() -> None:
    """语义不能反：伪装是加重信号，不是减分项。"""
    out = report_html.render_to_string(
        _report([_ip_lead("198.51.100.7", sni_masquerade=["music.example.com"])])
    )
    assert "加重信号，非减分项" in out


def test_sni_masquerade_absent_renders_no_warning() -> None:
    out = report_html.render_to_string(_report([_ip_lead("198.51.100.7")]))
    assert "的名义握手" not in out


def test_sni_masquerade_survives_advice_skip() -> None:
    out = report_html.render_to_string(
        _report([_ip_lead("198.51.100.7", advice=infra.ADVICE_SKIP, sni_masquerade=["music.example.com"])])
    )
    assert "的名义握手" in out


# ---------------------------------------------------------------------------
# ★安全：外部数据一律转义（RDAP/ASN org 名、SNI 域名都来自外部）
# ---------------------------------------------------------------------------


def test_external_org_name_cannot_inject_markup() -> None:
    """ASN org 名来自外部富化响应；埋 <img onerror> 必须以转义形式落地。"""
    out = _render_with_attribution("198.51.100.7")
    assert "<img src=x" not in out
    assert "&lt;img src=x" in out


def test_external_sni_name_cannot_inject_markup() -> None:
    """SNI 域名来自样本流量，同样是外部数据。"""
    out = report_html.render_to_string(
        _report([_ip_lead("198.51.100.7", sni_masquerade=["<script>alert(1)</script>"])])
    )
    assert "<script>alert(1)</script>" not in out
    assert "&lt;script&gt;" in out


def test_no_double_escaping_in_warnings() -> None:
    """HTML 出口不得再叠一层 markdown 转义（会渲染出 &amp;lt; 这种脏字符）。"""
    out = report_html.render_to_string(
        _report(
            [_ip_lead("198.51.100.7", shape_uncertain=True, sni_masquerade=["a-b.example.com"])]
        )
    )
    assert "&amp;lt;" not in out
    assert "a-b.example.com" in out, "markdown 的 _md_safe 转义不该漏进 HTML 出口"


def test_emphasis_is_rendered_as_tags_not_literal_asterisks() -> None:
    """强调走 <strong>；markdown 的 ** 不该原样漏进 HTML。"""
    out = report_html.render_to_string(_report([_ip_lead("10.0.0.1", shape_uncertain=True)]))
    assert "<strong>⚠ 标的形态存疑：</strong>" in out
    assert "**⚠ 标的形态存疑：**" not in out


# ---------------------------------------------------------------------------
# 出口中性层本身（letters 侧，两出口共用）
# ---------------------------------------------------------------------------


def test_markdown_projection_is_unchanged() -> None:
    """★中性层重构后，markdown 出口的字面必须与重构前逐字节一致（letters 出口不许有可见变化）。"""
    assert letters.SHAPE_UNCERTAIN_WARNING == (
        "**⚠ 标的形态存疑：** 该值四段数字均偏低、且在样本中未见以地址形式使用（无端口、"
        "不在 URL 内），形态上与版本号/序号无法区分；判定为地址是靠 ASN 归属落在云/IDC 托管段"
        "推得，非样本内的地址性证据。**发函前请人工确认该值确系网络地址**——若实为版本串，"
        "本函标的不存在，会向无关的云厂商索取一个并不存在的租户。"
    )


def test_sni_markdown_projection_is_unchanged() -> None:
    assert letters.sni_masquerade_warning(["a.example.com"]) == (
        "**⚠ 该连接以 a\\.example\\.com 的名义握手：** 这些域名仅作为 SNI 出现在"
        "**非标准 TLS 端口**上，系伪装、不代表本地址的运营方——被冒用域名的持有方与本案无关，"
        "**切勿向其发函**。本函标的即上述 IP 与端口。伪装本身是自建协议混入背景流量的"
        "加重信号，非减分项。"
    )


def test_sni_spans_empty_for_no_names() -> None:
    assert letters.sni_masquerade_warning_spans([]) == ()
    assert letters.sni_masquerade_warning_spans(["  "]) == ()
    assert letters.sni_masquerade_warning([]) == ""


def test_ip_chain_view_tolerates_bad_input() -> None:
    """坏输入容错、绝不抛（letters 模块铁律）。"""
    assert letters.ip_chain_view(None) is None  # type: ignore[arg-type]
    assert letters.ip_chain_view("nope") is None  # type: ignore[arg-type]
    assert letters.attribution_chain_view(None) == ([], 0)  # type: ignore[arg-type]
    assert letters.attribution_chain_view({"ips": "nope"}) == ([], 0)
    assert letters.attribution_chain_view({"ips": [{}, {"ip": "  "}]}) == ([], 0)


def test_html_render_tolerates_bad_attribution_shapes() -> None:
    """端点 enrichment.attribution 形状坏掉时，渲染不得抛。"""
    for bad in ("nope", 123, [], {"ips": {}}, {"ips": [None, 5]}):
        out = report_html.render_to_string(
            _report(
                [_ip_lead("198.51.100.7")],
                [Endpoint(value="198.51.100.7", kind="ip", enrichment={"attribution": bad})],
            )
        )
        assert letters.ATTRIBUTION_CHAIN_HEADING not in out


def test_endpoint_missing_kind_still_matches_via_wildcard() -> None:
    """端点缺 kind（手编 / 旧产物）时靠通配键捞回——归因不该因少个字段就静默消失。"""
    out = report_html.render_to_string(
        _report(
            [_ip_lead("198.51.100.7")],
            [Endpoint(value="198.51.100.7", kind="", enrichment={"attribution": _ATTRIBUTION})],
        )
    )
    assert "SYNTH-HOLDER-A" in out


def test_html_renders_downgrade_reasons() -> None:
    """★出口级：抑制账本的原因文案必须出现在渲染出的 HTML 里。

    降档原因不再拼 notes（撤销时才删得掉自己那句），于是人读报告时「为什么被压成待核」
    只能靠模板渲染 downgrades——漏渲染，研判者看到的就是一个无来由的档位。
    """
    lead = Lead(
        category=LeadCategory.DOMAIN,
        value="pressed.example.com",
        advice=infra.ADVICE_REVIEW,
        base_advice=infra.ADVICE_INVESTIGATE,
        confidence=Confidence.HIGH,
        downgrades={"source_tier": "仅见于第三方库文件/超大字符串表，疑似库内置"},
    )
    html = report_html.render_to_string(_report([lead]))
    assert "仅见于第三方库文件/超大字符串表" in html, "降档原因没渲染，档位在人眼里无来由"


def test_html_escapes_downgrade_reason_payload() -> None:
    """账本值经 Jinja autoescape 渲染——磁盘上的 dict 可能被手改，注入载荷不得原样落进 HTML。"""
    lead = Lead(
        category=LeadCategory.DOMAIN,
        value="pressed.example.com",
        advice=infra.ADVICE_REVIEW,
        base_advice=infra.ADVICE_INVESTIGATE,
        confidence=Confidence.HIGH,
        downgrades={"source_tier": "<img src=x onerror=alert(1)>"},
    )
    html = report_html.render_to_string(_report([lead]))
    assert "<img src=x onerror=alert(1)>" not in html
    assert "&lt;img" in html


# ---------------------------------------------------------------------------
# 路线 D2：可见性 / 保留意见 / 目标排除 / 扫描缺口 —— 送达**人**，不只送达 digest
# ---------------------------------------------------------------------------


def _render(meta: dict) -> str:
    return report_html.render_to_string(
        Report(package_name="com.example.synthetic", leads=[], endpoints=[],
               findings=[], analyzer_status=[], meta=meta)
    )


def test_html_surfaces_closure_reservations_and_exclusions() -> None:
    """★closure 的 warn 级保留意见与目标排除原因必须出现在人读报告里。

    此前它们只存在于 report.json 的 closure.checks / target_selection，digest 也没投影——
    于是一份 complete 报告的读者不知道它带着「目标集可能不全」这样的限定，
    而「没有调证目标」会被读成「样本真没有端点」。

    突变：删模板里那两个区块，或删 digest 的 checks/target_selection 投影 → 本测试红。
    """
    html = _render({
        "closure": {
            "status": "complete", "targets": [],
            "checks": [{"id": "evidence_visibility", "status": "warn",
                        "reason": "目标全由运行时归因，目标集可能不全"}],
            "target_selection": {"repack_excluded": 2},
        }
    })
    assert "目标集可能不全" in html, "warn 级保留意见没送达人读出口"
    assert "重打包件隔离" in html, "目标被排除的原因没解释，读者会以为样本没有端点"
    assert "这不代表样本没有对应端点" in html, "缺少防误读的明示"


def test_html_surfaces_visibility_and_coverage_gaps() -> None:
    """★「未发现 ≠ 已穷尽」：可见性与扫描缺口必须让读报告的人看见。"""
    html = _render({
        "visibility": {
            "blocked_claims": ["静态端点已穷尽"],
            "sources": {"resource": {"visibility": "partial",
                                     "why": ["card_merchant 资源面未扫全"]}},
        },
        "card_merchant_oversize_skipped": 1,
    })
    assert "静态端点已穷尽" in html, "不成立的断言没被列出来"
    assert "card_merchant 资源面未扫全" in html, "各来源可见性依据没渲出"
    assert "card_merchant_oversize_skipped" in html, "扫描缺口没渲出"
    assert "不代表样本没有" in html, "缺少「未发现≠不存在」的明示"


@pytest.mark.parametrize("with_status", [False, True])
def test_html_flags_missing_analyzers_without_changing_status(with_status: bool) -> None:
    from fxapk.report.json import to_dict

    report = _report([])
    if with_status:
        report.analyzer_status.append({"name": "synthetic", "status": "ran", "reason": ""})
    original = report_html.render_to_string(report)
    report.meta["missing_analyzers"] = []
    assert report_html.render_to_string(report) == original
    assert "已注册的分析器未被发现" not in original

    report.meta["missing_analyzers"] = ["PRIVATE_NAME", "<PRIVATE_VALUE>"]
    before = to_dict(report)
    html = report_html.render_to_string(report)
    section = html.split('<section id="analyzer-status">', 1)[1].split("</section>", 1)[0]
    warnings = [line for line in section.splitlines(keepends=True) if "已注册的分析器未被发现" in line]
    assert len(warnings) == 1 and "确认是否" in warnings[0]
    assert html.replace(warnings[0], "", 1) == original
    assert "PRIVATE_" not in html
    assert to_dict(report) == before


@pytest.mark.parametrize("raw", [None, False, "PRIVATE_VALUE", {"PRIVATE_KEY": 1}, [None, 3]])
def test_html_malformed_discovery_record_only_requests_review(raw: object) -> None:
    html = _render({"missing_analyzers": raw})
    assert "核对分析环境和本轮日志" in html
    assert "PRIVATE_" not in html
    assert "无分析器状态记录" in html


def test_html_without_new_signals_renders_clean() -> None:
    """反向护栏：旧报告没有这些字段时整段不渲染，不留空壳标题。"""
    html = _render({"closure": {"status": "complete", "targets": []}})
    assert "结论的保留意见" not in html
    assert "看到了多少" not in html
    assert 'id="review-domains"' not in html


def test_html_separates_primary_need_and_pending_review_tables_preserving_provenance() -> None:
    """A36：主控表（control-domains）与待复核表（review-domains）严格分区，且待复核线索保留原始 source_refs 出处。"""
    from fxapk.core.models import Evidence, EvidenceScope

    primary_host = "primary-node" + ".test"
    review_host = "review-only-node" + ".test"
    primary_lead = Lead(
        category=LeadCategory.DOMAIN,
        value=primary_host,
        advice=infra.ADVICE_INVESTIGATE,
        base_advice=infra.ADVICE_INVESTIGATE,
        confidence=Confidence.HIGH,
        source_refs=[
            Evidence(
                source="dex",
                location="classes.dex#primary-anchor",
                snippet="primary-c2-anchor",
                scope=EvidenceScope.CASE_EVIDENCE,
            )
        ],
    )
    review_lead = Lead(
        category=LeadCategory.DOMAIN,
        value=review_host,
        advice=infra.ADVICE_INVESTIGATE,
        base_advice=infra.ADVICE_INVESTIGATE,
        confidence=Confidence.MEDIUM,
        source_refs=[
            Evidence(
                source="batch",
                location="batch-feed.csv#row-17",
                snippet="batch-provenance-marker",
                scope=EvidenceScope.BATCH_REFERENCE,
            )
        ],
    )
    endpoint_review_lead = Lead(
        category=LeadCategory.IP,
        value="198.51.100.42:8443/tcp",
        advice=infra.ADVICE_REVIEW,
        base_advice=infra.ADVICE_INVESTIGATE,
        confidence=Confidence.LOW,
        source_refs=[],
    )
    endpoint_for_review = Endpoint(
        value="198.51.100.42",
        kind="ip",
        evidences=[
            Evidence(
                source="resource",
                location="res/raw/fallback.json#line-9",
                snippet="endpoint-fallback-provenance",
                scope=EvidenceScope.BATCH_REFERENCE,
            )
        ],
    )
    html = report_html.render_to_string(
        _report([primary_lead, review_lead, endpoint_review_lead], [endpoint_for_review])
    )
    control_sec = html.split('<section id="control-domains">', 1)[1].split("</section>", 1)[0]
    review_sec = html.split('<section id="review-domains">', 1)[1].split("</section>", 1)[0]

    assert primary_host in control_sec
    assert "classes.dex#primary-anchor" in control_sec
    assert review_host not in control_sec
    assert "198.51.100.42:8443/tcp" not in control_sec

    assert review_host in review_sec
    assert "batch-feed.csv#row-17" in review_sec
    assert "batch-provenance-marker" in review_sec
    assert "198.51.100.42:8443/tcp" in review_sec
    assert "res/raw/fallback.json#line-9" in review_sec
    assert "endpoint-fallback-provenance" in review_sec


def test_html_pending_review_lead_keeps_admitted_and_unadmitted_provenance() -> None:
    """A36：待复核线索同时带已准入引用与未准入出处时，两类出处都保留；已准入引用不改 scope。"""
    from fxapk.core.models import Evidence, EvidenceScope

    mixed_host = "mixed-review-node" + ".test"
    need_host = "mixed-need-node" + ".test"

    def _admitted_ref(location: str, snippet: str) -> Evidence:
        return Evidence(
            source="dex", location=location, snippet=snippet, scope=EvidenceScope.CASE_EVIDENCE
        )

    def _batch_ref(location: str, snippet: str) -> Evidence:
        return Evidence(
            source="batch", location=location, snippet=snippet, scope=EvidenceScope.BATCH_REFERENCE
        )

    mixed_lead = Lead(
        category=LeadCategory.DOMAIN,
        value=mixed_host,
        advice=infra.ADVICE_REVIEW,
        base_advice=infra.ADVICE_REVIEW,
        confidence=Confidence.MEDIUM,
        source_refs=[
            _admitted_ref("classes.dex#mixed-admitted", "mixed-admitted-marker"),
            _batch_ref("batch-feed.csv#row-88", "mixed-batch-marker"),
            Evidence(
                source="dex",
                location="classes.dex#mixed-comment",
                snippet="mixed-weak-marker",
                scope=EvidenceScope.CASE_EVIDENCE,
                reference_status="comment-only",
            ),
        ],
    )
    need_lead = Lead(
        category=LeadCategory.DOMAIN,
        value=need_host,
        advice=infra.ADVICE_INVESTIGATE,
        base_advice=infra.ADVICE_INVESTIGATE,
        confidence=Confidence.HIGH,
        source_refs=[
            _admitted_ref("classes.dex#need-admitted", "need-admitted-marker"),
            _batch_ref("batch-feed.csv#row-99", "need-batch-marker"),
        ],
    )
    mixed_endpoint = Endpoint(
        value=mixed_host,
        kind="domain",
        evidences=[
            Evidence(
                source="resource",
                location="res/raw/mixed.json#line-3",
                snippet="mixed-endpoint-marker",
                scope=EvidenceScope.CASE_EVIDENCE,
            )
        ],
    )

    def _build() -> Report:
        return _report([mixed_lead, need_lead], [mixed_endpoint])

    html = report_html.render_to_string(_build())
    control_sec = html.split('<section id="control-domains">', 1)[1].split("</section>", 1)[0]
    review_sec = html.split('<section id="review-domains">', 1)[1].split("</section>", 1)[0]

    assert mixed_host in review_sec
    assert mixed_host not in control_sec
    # 已准入引用：来源标记与位置原样保留。
    assert (
        '<span class="muted">[dex]</span> <span class="mono">classes.dex#mixed-admitted</span>'
        in review_sec
    )
    assert "mixed-admitted-marker" in review_sec
    # 未准入的批次参考与弱引用出处同样保留。
    assert (
        '<span class="muted">[batch]</span> <span class="mono">batch-feed.csv#row-88</span>'
        in review_sec
    )
    assert "mixed-batch-marker" in review_sec
    assert "classes.dex#mixed-comment" in review_sec
    assert "mixed-weak-marker" in review_sec
    # 同值端点上已准入的直接证据并入出处。
    assert "res/raw/mixed.json#line-3" in review_sec
    assert "mixed-endpoint-marker" in review_sec

    # 「建议调证」线索口径不变：只展示准入引用。
    assert need_host in control_sec
    assert "classes.dex#need-admitted" in control_sec
    assert "batch-feed.csv#row-99" not in html
    assert "need-batch-marker" not in html

    class _RecordingTemplate:
        def __init__(self) -> None:
            self.context: dict[str, object] = {}

        def render(self, **context: object) -> str:
            self.context = context
            return ""

    source = _build()
    recorder = _RecordingTemplate()
    report_html._render_template(recorder, source)
    rendered = recorder.context["report"]
    assert isinstance(rendered, Report)
    by_value = {lead.value: lead for lead in rendered.leads}
    assert [
        (ref.source, ref.location, ref.scope) for ref in by_value[mixed_host].source_refs
    ] == [
        ("dex", "classes.dex#mixed-admitted", EvidenceScope.CASE_EVIDENCE),
        ("batch", "batch-feed.csv#row-88", EvidenceScope.BATCH_REFERENCE),
        ("dex", "classes.dex#mixed-comment", EvidenceScope.LEGACY_UNSPECIFIED),
        ("resource", "res/raw/mixed.json#line-3", EvidenceScope.CASE_EVIDENCE),
    ]
    assert [
        (ref.source, ref.location, ref.scope) for ref in by_value[need_host].source_refs
    ] == [("dex", "classes.dex#need-admitted", EvidenceScope.CASE_EVIDENCE)]
    # 渲染投影不回写调用方传入的线索。
    assert [ref.scope for ref in mixed_lead.source_refs] == [
        EvidenceScope.CASE_EVIDENCE,
        EvidenceScope.BATCH_REFERENCE,
        EvidenceScope.CASE_EVIDENCE,
    ]


def test_html_enrichment_strips_port_proto_and_gates_on_provider_hit() -> None:
    """A36：带 :port/proto 的 IPv4/IPv6 线索回查裸 IP 富化，且严格经 provider_payload_if_hit 过滤非 hit 槽位。"""
    from fxapk.core.models import Evidence, EvidenceScope

    stale_host = "stale-node" + ".test"
    ipv4_lead = Lead(
        category=LeadCategory.IP,
        value="198.51.100.7:31861/tcp",
        advice=infra.ADVICE_INVESTIGATE,
        base_advice=infra.ADVICE_INVESTIGATE,
        confidence=Confidence.HIGH,
        source_refs=[Evidence(source="runtime-pcap", location="capture.pcap", scope=EvidenceScope.CASE_EVIDENCE)],
    )
    ipv6_lead = Lead(
        category=LeadCategory.IP,
        value="[2001:db8::7]:8443/tcp",
        advice=infra.ADVICE_INVESTIGATE,
        base_advice=infra.ADVICE_INVESTIGATE,
        confidence=Confidence.HIGH,
        source_refs=[Evidence(source="runtime-pcap", location="capture.pcap", scope=EvidenceScope.CASE_EVIDENCE)],
    )
    stale_domain_lead = Lead(
        category=LeadCategory.DOMAIN,
        value=stale_host,
        advice=infra.ADVICE_INVESTIGATE,
        base_advice=infra.ADVICE_INVESTIGATE,
        confidence=Confidence.HIGH,
        source_refs=[Evidence(source="dex", location="classes.dex", scope=EvidenceScope.CASE_EVIDENCE)],
    )
    endpoints = [
        Endpoint(
            value="198.51.100.7",
            kind="ip",
            enrichment={
                "source_status": {
                    "asn": {"status": "hit"},
                    "whois": {"status": "failed", "reason": "timeout"},
                },
                "asn": {"asn": "AS64500", "org": "SYNTH-V4-HOSTING", "country": "SG"},
                "whois": {"registrant": "STALE-FAILED-WHOIS"},
            },
        ),
        Endpoint(
            value="2001:db8::7",
            kind="ip",
            enrichment={
                "source_status": {"asn": {"status": "hit"}},
                "asn": {"asn": "AS64501", "org": "SYNTH-V6-HOSTING", "country": "JP"},
            },
        ),
        Endpoint(
            value=stale_host,
            kind="domain",
            enrichment={
                "source_status": {
                    "rdap": {"status": "no_record"},
                    "icp": {"status": "skipped"},
                    "dns": {"status": "disabled"},
                },
                "rdap": {"registrant": "STALE-NO-RECORD-RDAP"},
                "icp": {"subject": "STALE-SKIPPED-ICP"},
                "dns": {"ips": ["203.0.113.99"]},
            },
        ),
    ]
    html = report_html.render_to_string(
        _report([ipv4_lead, ipv6_lead, stale_domain_lead], endpoints)
    )
    assert "AS64500" in html and "SYNTH-V4-HOSTING" in html
    assert "AS64501" in html and "SYNTH-V6-HOSTING" in html
    assert "STALE-FAILED-WHOIS" not in html
    assert "STALE-NO-RECORD-RDAP" not in html
    assert "STALE-SKIPPED-ICP" not in html
    assert "203.0.113.99" not in html


def test_html_uncompressed_ipv6_multi_endpoint_merge_and_review_c2_badge_cleared() -> None:
    """B2-6 对抗回归：非压缩 IPv6 规范化匹配、同 IP 多端点富化合并，且待复核区未准入线索不误亮 C2/实连红标。"""
    from fxapk.core.models import Evidence, EvidenceScope

    v6_lead = Lead(
        category=LeadCategory.IP,
        value="[2001:db8::9]:8443/tcp",
        advice=infra.ADVICE_INVESTIGATE,
        base_advice=infra.ADVICE_INVESTIGATE,
        confidence=Confidence.HIGH,
        source_refs=[Evidence(source="runtime-pcap", location="capture.pcap", scope=EvidenceScope.CASE_EVIDENCE)],
    )
    multi_ip_lead = Lead(
        category=LeadCategory.IP,
        value="198.51.100.88",
        advice=infra.ADVICE_INVESTIGATE,
        base_advice=infra.ADVICE_INVESTIGATE,
        confidence=Confidence.HIGH,
        source_refs=[Evidence(source="runtime-pcap", location="capture.pcap", scope=EvidenceScope.CASE_EVIDENCE)],
    )
    dirty_review_host = "dirty-review" + ".test"
    dirty_review_lead = Lead(
        category=LeadCategory.DOMAIN,
        value=dirty_review_host,
        advice=infra.ADVICE_REVIEW,
        base_advice=infra.ADVICE_REVIEW,
        confidence=Confidence.LOW,
        source_refs=[],
    )
    endpoints = [
        Endpoint(
            value="2001:0db8:0:0:0:0:0:9",
            kind="ip",
            enrichment={
                "source_status": {"asn": {"status": "hit"}},
                "asn": {"asn": "AS64509", "org": "UNCOMPRESSED-V6-ORG", "country": "SG"},
            },
        ),
        Endpoint(
            value="198.51.100.88:80",
            kind="ip",
            enrichment={
                "source_status": {"asn": {"status": "hit"}},
                "asn": {"asn": "AS64588", "org": "MULTI-EP-ASN-ORG", "country": "SG"},
            },
        ),
        Endpoint(
            value="198.51.100.88:443",
            kind="ip",
            enrichment={
                "source_status": {"ip_rdap": {"status": "hit"}},
                "ip_rdap": {"name": "MULTI-EP-RDAP-NET"},
            },
        ),
        Endpoint(
            value=dirty_review_host,
            kind="domain",
            enrichment={
                "runtime": {"sequence_identity_unconfirmed": True},
            },
            evidences=[
                Evidence(
                    source="runtime",
                    location="unconfirmed-round::flows.mitm",
                    snippet="unconfirmed-runtime-provenance",
                    scope=EvidenceScope.CASE_EVIDENCE,
                )
            ],
        ),
    ]
    enriched_map = report_html.build_enrichment_by_endpoint(
        endpoints, [v6_lead, multi_ip_lead, dirty_review_lead]
    )
    assert enriched_map["[2001:db8::9]:8443/tcp"]["asn"]["org"] == "UNCOMPRESSED-V6-ORG"
    assert "asn" in enriched_map["198.51.100.88"] and "ip_rdap" in enriched_map["198.51.100.88"]

    html = report_html.render_to_string(
        _report([v6_lead, multi_ip_lead, dirty_review_lead], endpoints)
    )
    assert "UNCOMPRESSED-V6-ORG" in html
    assert "MULTI-EP-ASN-ORG" in html
    review_sec = html.split('<section id="review-domains">', 1)[1].split("</section>", 1)[0]
    assert dirty_review_host in review_sec
    assert "unconfirmed-round::flows.mitm" in review_sec
    assert "c2-row" not in review_sec
    assert "实连已观测" not in review_sec
    assert "运行时出现" not in review_sec
