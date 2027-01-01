"""fxapk.report.letters — 把 report.json 的 leads 套打成「调证函 / 协查文书」草稿。

fxapk 的 Lead 已结构化 subject/where_to_request/evidence_to_obtain/value/source_refs，
离「一步生成可发的协查函草稿」只差一个模板引擎。本模块把可办案化的线索变成结构化文书
草稿（markdown 正文 + 字段 dict），让办案动作（向交易所发函冻结收款地址、向注册商调
WHOIS 实名、向云厂商调租户日志）有现成底稿。

铁律（与 report/ioc.py 一致）：纯函数层**禁** print/typer，对坏输入容错返回空/跳过，
**绝不抛**。唯一打印的地方是 cli 的 letters 命令。

严格过滤（核验明确要求，否则生成荒谬空壳函）——只对满足**全部**条件的 Lead 套打：
  1) advice == "建议调证"（只对建议调证的）；
  2) evidence_to_obtain 非空（没有可调取证据的不发函）；
  3) where_to_request 是**真实受文机关**——跳过含「非调证对象 / 无直接调证对象 /
     解密配方 / 跨样本关联」等标记的 Lead。背景：certificate 的 SIGNING Lead
     （where_to_request="证书指纹用于跨样本关联…无直接调证对象"）和 crypto_recipe 的 Lead
     （"（解密配方，非调证对象）…"）套进受文机关会生成空壳函，必须排除。
"""

from __future__ import annotations

import logging
import re
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from fxapk.core import infra
from fxapk.core.evidence_scope import project_serialized_leads
from fxapk.core.leads import is_redacted_cloud_provider_credential_value
from fxapk.core.models import display_lead_category
from fxapk.core.redact import is_redacted_turn_credential_value
from fxapk.core.registry import load_rules
from fxapk.core.provider_review import (
    catalog_request_route,
    observed_catalog_roles,
    generic_evidence_template,
    load_provider_subpoena_catalog,
    match_catalog_providers,
)
from fxapk.core.restore import restore_index, restored_sources_for
from fxapk.core.runtime_links import BusinessWindow
from fxapk.core.upload_config.presentation import filter_serialized_upload_report, project_upload

logger = logging.getLogger(__name__)

# 研判建议中代表「应套打调证函」的取值（过滤条件 1）。
_ADVICE_INVESTIGATE = "建议调证"

# where_to_request 命中任一标记即判定为「非真实受文机关」→ 跳过（过滤条件 3）。
# 这些是分析器对「无直接调证对象」类 Lead 的占位文案，套进受文机关会产生空壳函。
_NON_RECIPIENT_MARKERS: tuple[str, ...] = (
    "非调证对象",
    "无直接调证对象",
    "解密配方",
    "跨样本关联",
)

# 模板 YAML 名（fxapk/rules/letter_templates.yaml）。
_TEMPLATES_NAME = "letter_templates"

# 缺模板时的通用兜底键。
_DEFAULT_TEMPLATE_KEY = "_default"

# 文书顶部固定免责声明（法律措辞克制，不替办案单位下定性结论）。
DISCLAIMER: str = (
    "**本文书为线索建议草稿，需办案单位审核、依法定程序签发；"
    "受文机关为据线索推导的候选、非武断认定。**"
)

# 标的形态存疑时的额外警示（紧跟免责声明，在受文机关之前——发函的人必须先看到它）。
#
# ★这条警示的存在本身就是一次教训：产生它的那条判据原本只把保留意见写进 Lead.notes，并在
#   提交说明里声称"办案人发函前看得到"。而本模块全文不读 notes——发出去的是一封干净的、
#   指名某云厂商的调证函。保留意见必须自己走到出口，不能假定下游会去翻。
# ★出口中性的字句表示（唯一事实源）：每段标 ``em``（需强调）或 ``""``（普通）。
#
#   为什么不是一个 markdown 字符串：这套警示**有两个出口**——本模块（markdown）与 HTML 报告。
#   若各出口各存一份字面，改了一处忘另一处就是必然（本项目已在 notes→出口 上栽过两次，见
#   Lead.shape_uncertain / Lead.sni_masquerade 的注释）。字句只此一份，格式由各出口自己套。
EmphasisSpans = tuple[tuple[str, str], ...]

SHAPE_UNCERTAIN_WARNING_SPANS: EmphasisSpans = (
    ("em", "⚠ 标的形态存疑："),
    (
        "",
        " 该值四段数字均偏低、且在样本中未见以地址形式使用（无端口、"
        "不在 URL 内），形态上与版本号/序号无法区分；判定为地址是靠 ASN 归属落在云/IDC 托管段"
        "推得，非样本内的地址性证据。",
    ),
    ("em", "发函前请人工确认该值确系网络地址"),
    ("", "——若实为版本串，本函标的不存在，会向无关的云厂商索取一个并不存在的租户。"),
)


def spans_to_markdown(spans: EmphasisSpans) -> str:
    """强调段套 ``**``（markdown 出口）。"""
    return "".join(f"**{text}**" if kind == "em" else text for kind, text in spans)


def spans_to_plain(spans: EmphasisSpans) -> str:
    """丢掉强调、只留字句（供不吃 markdown 的出口做纯文本比对/降级展示）。"""
    return "".join(text for _, text in spans)


SHAPE_UNCERTAIN_WARNING: str = spans_to_markdown(SHAPE_UNCERTAIN_WARNING_SPANS)

# 人工放行警示（见 fxapk.core.restore）。与形态存疑并列渲染在受文机关之前。
#
# ★这是墓碑机制里最危险的那个消费面：这条线索本已被自动判据压住、不该套打，是**人**把它放
#   回来的。文书出口若不写这一句，产出的就是一份外观完全正常的函——读的人无从知道「机器本来
#   拦下了它、是有人放行的」，也就不会去追放行依据。墓碑不做真伪校验，可见性是唯一的保证，
#   而这里正是可见性最该落地的地方。
MANUAL_RESTORE_WARNING_SPANS: EmphasisSpans = (
    ("em", "⚠ 本条系人工放行："),
    (
        "",
        " 自动判据原本已将其降档、排除在本出口之外，是经人工核实后放回的（放行依据见报告的"
        " manual_restores 记录）。",
    ),
    ("em", "发函前请复核放行依据是否成立"),
    ("", "——放行记录不构成对该依据的核验，工具只如实记下有人放行过这件事。"),
)

MANUAL_RESTORE_WARNING: str = spans_to_markdown(MANUAL_RESTORE_WARNING_SPANS)


def manual_restore_warning(sources: list[str]) -> str:
    """有放行来源则给出警示字句，否则空串。"""
    return MANUAL_RESTORE_WARNING if sources else ""

# 厂商调证受理目录附录（fxapk/rules/provider_subpoena_catalog.yaml，离线、无网络）。
#
# ★纪律与墓碑/形态存疑同级：受理参考**只有两类状态**——已核验官方（带核验日期的公开
#   文件/页面）与未核实线索。未核实的一律不给任何受理渠道字样，只出通用取证清单；受理渠道
#   未知就是未知，编一个联系方式比没有更糟。目录里不存在法人实体字段，是有意的。
# JA4 属低区分度共享信号，只作旁证，文书中绝不输出原始指纹值或据其得出的识别性结论。


_CATALOG_ROLE_CN = {"edge_provider": "边缘/CDN（回源配置与边缘日志）",
                    "hosting_provider": "托管/云租户"}


#: 可展开云/CDN/DNS（基础设施角色）附录的线索类别。CONTACT / 注册商 / ICP 语境 /
#: 签名 / 配方等类别永远不得附加基础设施附录；SDK_SERVICE / PAYMENT 等第三方
#: 服务 lane 各自的 im/sms/payment 模板经 roles==[] 服务条目走自己的路，不受此门控。
#: BACKEND_CREDENTIAL 命中云厂商凭据时允许展开对应云厂商受理目录附录。
_INFRA_LEAD_CATEGORIES = frozenset({
    "DOMAIN", "IP", "URL", "ADMIN_PANEL", "SELF_HOSTED_IM", "REMOTE_CONFIG",
    "BACKEND_CREDENTIAL",
})
#: 注册商受文前缀（leads.py 域名线索 where 的固定形态）；同串里可能用「；」并入 CDN 等其他受文，
#: 须逐段判断：只出现在注册商段里的厂商不得因注册商身份展开基础设施附录。
_REGISTRAR_PREFIX = "域名注册商"
#: SDK_SERVICE 的 value 是 sdks.yaml 规则展示名；sms 类规则名一律带「短信」或 SMS 字样。
_SMS_LABEL = re.compile(r"短信|(?<![a-z0-9])sms(?![a-z0-9])", re.IGNORECASE)
_SMS_ROUTE: dict[str, Any] = {"route": "service", "roles": [], "templates": [(None, "sms_channel")]}


def _non_registrar_text(recipient: str) -> str:
    """受文按「；」分段后去掉注册商段，剩余段落即独立受文（可能为空）。"""
    return "；".join(s for s in recipient.split("；")
                    if not s.strip().startswith(_REGISTRAR_PREFIX))


def _letter_catalog() -> dict[str, Any]:
    """每次套打只载一次目录（含 bad-shape 容错），供 match/route/template 全链复用。"""
    return load_provider_subpoena_catalog()

#: 可按 SDK 标的名匹配的服务模板（受文机关是母公司、无法区分同主体的不同服务时）。
_TARGET_MATCHED_TEMPLATES = frozenset({"push_saas", "rtc_saas"})


def catalog_appendix_lines(hint_text: str,
                           attribution: dict[str, Any] | None = None,
                           catalog: dict[str, Any] | None = None,
                           allow_infra: bool = True,
                           sms_service: bool = False,
                           saas_target: str = "") -> list[str]:
    """按受文机关文本离线匹配厂商受理目录，输出文书附录行；无匹配 → 空 list。

    只引用：已核验官方出版物的**离线书目**（publisher/title/reviewed_on，不内嵌、不重构
    链接）或通用取证清单。绝不编造受理渠道、实体或日期；边缘厂商与源站/运营者严格分层，
    附录里显式写出该厂商不支撑运营者认定。
    ``attribution`` 为已投影脱敏的五层归因：只有该厂商在某层被正向观测到才按该角色出清单，
    否则保留「角色未确定」的候选路线；JA4 等共享信号不参与路线判定。
    ★hint_text **只含受文机关**：Lead.subject 多为注册人/备案主体（常是个人或母品牌公司），
    拿它做关键字会把注册人特征误读成基础设施证据—— registrar/ICP/CONTACT 类线索因此
    绝不该附加任何云/CDN 附录。
    注册商段（「域名注册商」前缀，按「；」分段）：只在注册商段命中、未在其他受文段命中的
    条目，仅保留同域归因里被独立正向观测到角色的基础设施条目（注册商身份本身不是云/CDN
    角色证据，Cloudflare 亦然）；其他段明确列出的 CDN 等受文照常保留。
    ``sms_service``：已识别的短信 SDK 线索——只保留目录里带 sms 类别的条目，并且只出短信
    通道清单，既不出基础设施清单也不当作其他服务。
    """
    matches = match_catalog_providers(hint_text, catalog)
    if saas_target and not sms_service:
        # 只用标的名补推送/RTC 服务条目；IM 等既有路由仍只按受文机关匹配。
        seen = {m.get("provider_id") for m in matches}
        matches += [m for m in match_catalog_providers(saas_target, catalog)
                    if m.get("evidence_template") in _TARGET_MATCHED_TEMPLATES
                    and not m.get("roles") and m.get("provider_id") not in seen]
    if sms_service:
        matches = [m for m in matches if "sms" in m.get("categories", [])]
    elif not allow_infra:
        # 非基础设施语境（CONTACT / 注册商 / ICP / 凭据等线索）：云/CDN/DNS 附录整类不展开，
        # IM/短信/支付等**服务接入方**条目不受影响——它们本就按自己的服务模板出函。
        matches = [m for m in matches if not m.get("roles")]
    else:
        independent = {m.get("provider_id")
                       for m in match_catalog_providers(_non_registrar_text(hint_text), catalog)}
        matches = [m for m in matches
                   if m.get("provider_id") in independent
                   or (m.get("roles") and observed_catalog_roles(m, attribution))]
    if not matches:
        return []
    lines: list[str] = ["## 厂商调证受理参考（离线目录，经授权人员人工审核后引用）", ""]
    for entry in matches:
        name = _md_safe(entry.get("name") or entry.get("provider_id") or "")
        lines.append(f"### {name}")
        lines.append("")
        route = _SMS_ROUTE if sms_service else catalog_request_route(entry, attribution)
        if entry.get("roles") and not sms_service:
            roles = "、".join(entry["roles"])
            lines.append(
                f"- 基础设施角色（候选）：{roles}——边缘/托管角色**不等于** App 实际运营者；"
                "运营者认定须另有第一方证据。"
            )
            if route["route"] == "observed":
                seen = "、".join(_CATALOG_ROLE_CN[r] for r in route["roles"])
                lines.append(
                    f"- 归属链已观测角色：{seen}。仅按已观测角色出清单；"
                    "边缘证据不推断源站/托管方，也不推断运营者。"
                )
            else:
                lines.append(
                    "- 角色**未确定**（候选路线）：归属链未正向观测到该厂商承担的具体角色，"
                    "以下候选清单须先核实角色再裁剪；JA4 等共享指纹不用于确定路线。"
                )
        refs = entry.get("references") or []
        if entry.get("intake_status") == "verified_official" and refs:
            guides = [r for r in refs if r.get("kind") == "law_enforcement_guidelines"]
            policies = [r for r in refs if r.get("kind") != "law_enforcement_guidelines"]
            if guides:
                lines.append("- 已核验官方受理参考（厂商公开的政府/监管部门数据请求指南，离线书目、不含链接）：")
                for ref in guides:
                    lines.append(
                        f"  - {ref['title']}（{ref['publisher']}，核验日期 {ref['reviewed_on']}）"
                    )
            if policies:
                lines.append(
                    "- 官方政策参考（仅公开政策出版物书目，**不证明**已核验的服务受理渠道或法律授权；"
                    "本工具不内嵌、不重构链接）："
                )
                for ref in policies:
                    lines.append(
                        f"  - {ref['title']}（{ref['publisher']}，核验日期 {ref['reviewed_on']}）"
                    )
        else:
            lines.append(
                "- 受理渠道**未核实**：本工具不掌握该厂商已核验的调证受理渠道，"
                "发函前请经授权人员依法人工审核受理主体与渠道；以下为通用取证清单。"
            )
        for role, key in route["templates"]:
            items = generic_evidence_template(str(key or ""), catalog)
            if not items:
                continue
            label = f"·{_CATALOG_ROLE_CN[role]}" if role else ""
            lines.append(f"- 通用取证清单{label}（按类别套用，须按个案裁剪）：")
            for item in items:
                lines.append(f"  - {_md_collapse(item)}")
        lines.append("")
    lines.append(
        "> 说明：以上匹配仅按归属文本关键字离线命中，属候选提示而非认定；"
        "JA4 类指纹为低区分度共享信号，不得单独作为调证对象认定依据。"
        "实际受理渠道未知，以发函前核实为准；仅调取涉案时间段内个案最小必要字段。"
    )
    lines.append("")
    return lines

# SNI 伪装警示（见 Lead.sni_masquerade）。与形态存疑并列渲染在受文机关之前。
#
# ★注意它**不质疑本函该不该发**——恰恰相反，伪装是加重信号。它防的是另一件事：读函的人看到
#   证据摘要里的 SNI 是个知名域名，顺手把函发给被冒用的那家公司。那是把无关企业写成嫌疑方。
def sni_masquerade_warning_spans(
    names: list[str], escape: Callable[[str], str] | None = None
) -> EmphasisSpans:
    """按借用的域名渲染伪装警示的**出口中性**字句段；空列表 → 空元组。

    ``escape`` 决定域名（来自样本流量的外部数据）如何中性化，由出口注入：markdown 出口传
    :func:`_md_safe`；HTML 出口传 ``None``——Jinja2 autoescape 会在渲染时转义，这里若再escape
    一次会双重转义（``&amp;lt;`` 那种）。**两个出口都必须转义，只是转义发生在不同层。**
    """
    safe = [(escape or (lambda s: s))(str(n)) for n in names if str(n).strip()]
    if not safe:
        return ()
    return (
        ("em", f"⚠ 该连接以 {'、'.join(safe)} 的名义握手："),
        ("", " 这些域名仅作为 SNI 出现在"),
        ("em", "非标准 TLS 端口"),
        ("", "上，系伪装、不代表本地址的运营方——被冒用域名的持有方与本案无关，"),
        ("em", "切勿向其发函"),
        ("", "。本函标的即上述 IP 与端口。伪装本身是自建协议混入背景流量的加重信号，非减分项。"),
    )


def sni_masquerade_warning(names: list[str]) -> str:
    """按借用的域名渲染伪装警示（markdown 出口）；名字来自样本流量，须 _md_safe 转义。空列表 → 空串。"""
    return spans_to_markdown(sni_masquerade_warning_spans(names, escape=_md_safe))

# 文件名安全化：去掉文件系统非法字符 + 控制字符。
_UNSAFE_FILENAME_CHARS = re.compile(r'[\\/:*?"<>|\x00-\x1f]+')

# markdown 中性化：折叠空白（含换行，堵住跳出单行结构造伪标题/伪字段的口子）+ 转义结构/行内语法字符。
_MD_WHITESPACE_RUN = re.compile(r"\s+")
_MD_SPECIAL_CHARS = re.compile(r"([\\`*_{}\[\]()#+\-.!|>&<])")
_EMPTY_PARENS_RE = re.compile(r"[（(]\s*[)）]")


def _str_or_empty(value: Any) -> str:
    """把字段值转成字符串；None / 缺失 → 空串。"""
    if value is None:
        return ""
    return str(value)


def _strip_empty_parens(value: str) -> str:
    """剥除空括号 ``()`` / ``（）`` 残影并折叠多余空白。"""
    cleaned = value
    while True:
        nxt = _EMPTY_PARENS_RE.sub("", cleaned)
        if nxt == cleaned:
            break
        cleaned = nxt
    return _MD_WHITESPACE_RUN.sub(" ", cleaned).strip()


def _md_collapse(value: str) -> str:
    """折叠所有空白（含换行）为单空格——堵住值里塞换行伪造新列表项/标题行的结构注入。
    用于本身是静态文案、无需字符级转义、但仍须防结构注入的字段（evidence_to_obtain）。"""
    return _MD_WHITESPACE_RUN.sub(" ", str(value)).strip()


def _code_safe(value: str) -> str:
    """把值安全嵌入单反引号 code span：折叠空白 + 中和反引号（防 code span 逃逸破坏 md）。

    用于 evidence_refs——其降级形态 ``source:location`` 的 location 是**样本派生路径**、攻击者可控，
    含反引号的路径会逃出 ``` `...` ``` 破坏生成的调证函草稿（codex C2）。反引号替为视觉近似的
    U+02CB(ˋ)，既杜绝逃逸又保留可读的锚点形态。
    """
    return _md_collapse(value).replace("`", "ˋ")


def _md_safe(value: str) -> str:
    """把可能来自不可信样本内容的字段值转成安全内嵌 markdown 文本。

    只对**攻击者可控字段**（Lead.value / Lead.subject，抽取自样本）调用——分析器自身固定
    文案（模板标题、evidence_to_obtain 等）不含样本内容，无需转义。
    折叠所有空白（含换行）为单空格，堵住"值里塞换行伪造新标题/字段行"的口子；再转义
    markdown 结构/行内语法字符，防止值被渲染成标题/加粗/链接/代码块而非纯文本。
    """
    collapsed = _MD_WHITESPACE_RUN.sub(" ", value).strip()
    return _MD_SPECIAL_CHARS.sub(r"\\\1", collapsed)


def _str_list(value: Any) -> list[str]:
    """把字段规整为去重保序的非空 str 列表（容忍 None / 非 list / 含非 str / 空白元素）。"""
    if not isinstance(value, list):
        return []
    out: list[str] = []
    seen: set[str] = set()
    for item in value:
        if isinstance(item, str):
            text = _strip_empty_parens(item)
        elif item is not None:
            # 非 str（如数字）也尽力字符串化，避免丢证据项。
            text = _strip_empty_parens(str(item))
        else:
            continue
        if text and text not in seen:
            seen.add(text)
            out.append(text)
    return out


def _is_non_recipient(where_to_request: str) -> bool:
    """where_to_request 是否为「非真实受文机关」占位文案（命中任一标记即 True）。"""
    return any(marker in where_to_request for marker in _NON_RECIPIENT_MARKERS)


def _is_masqueraded_domain(lead: dict[str, Any]) -> bool:
    """本条 Lead 的标的自身是否为**被冒用**的域名（自己出现在自己的 sni_masquerade 里）。

    ★出口硬闸，与上游各级判据相互独立。上游任何一环判错，套打出来的就是一份指向被冒用服务
      持有方的文书——这是本项目最重的那类误判，必须在出口再挡一次，而不是信任链路上游。
      实测（1.4.0）上游三处同时失守，文书已真的生成，故补此闸。
    """
    if str(lead.get("category") or "").upper() != "DOMAIN":
        return False
    names = lead.get("sni_masquerade")
    if not isinstance(names, list):
        return False
    value = str(lead.get("value") or "").strip().lower().rstrip(".")
    if not value:
        return False
    return any(str(n).strip().lower().rstrip(".") == value for n in names)


def _is_actionable(lead: dict[str, Any]) -> bool:
    """该 Lead 是否可套打（满足全部 5 个条件）。"""
    if lead.get("advice") != _ADVICE_INVESTIGATE:
        return False  # 条件 1：只对建议调证的
    if not _str_list(lead.get("evidence_to_obtain")):
        return False  # 条件 2：必须有可调取证据
    recipient = _strip_empty_parens(_str_or_empty(lead.get("where_to_request")))
    if not recipient:
        return False  # 无受文机关（含纯空括号占位）
    if _is_non_recipient(recipient):
        return False  # 条件 3：跳过非真实受文机关占位文案
    if _is_masqueraded_domain(lead):
        return False  # 条件 4：标的自身是被冒用的域名——绝不向其持有方发函
    if (
        str(lead.get("category") or "").strip().upper() == "BACKEND_CREDENTIAL"
        and (
            is_redacted_cloud_provider_credential_value(lead.get("value"))
            or is_redacted_turn_credential_value(lead.get("value"))
        )
    ):
        return False  # 条件 5：旧版脱敏占位标记（=[REDACTED]）缺少原始凭据值，不直接出函
    return True


def _evidence_refs(lead: dict[str, Any]) -> list[str]:
    """从 source_refs 取每条 Evidence 的 evidence_id；无则降级为 source:location（保序去重）。

    report.json 的 Evidence 已带 evidence_id（report/json.py 注入）。坏形状容错跳过。
    """
    refs = lead.get("source_refs")
    if not isinstance(refs, list):
        return []
    out: list[str] = []
    seen: set[str] = set()
    for ref in refs:
        if not isinstance(ref, dict):
            continue
        eid = ref.get("evidence_id")
        if isinstance(eid, str) and eid.strip():
            token = eid.strip()
        else:
            # 降级：source:location（与 ioc._first_source 同构）。
            source = _str_or_empty(ref.get("source"))
            location = _str_or_empty(ref.get("location"))
            if not (source or location):
                continue
            token = f"{source}:{location}"
        if token not in seen:
            seen.add(token)
            out.append(token)
    return out


def _load_templates() -> dict[str, dict[str, str]]:
    """读取 letter_templates.yaml，规整为 {category: {field: text}}；坏形状返回空 dict。"""
    data = load_rules(_TEMPLATES_NAME)
    if not isinstance(data, dict):
        logger.warning("letter_templates 顶层应为 dict，实际 %s；走通用兜底", type(data).__name__)
        return {}
    out: dict[str, dict[str, str]] = {}
    for key, value in data.items():
        if not isinstance(key, str) or not isinstance(value, dict):
            continue
        tmpl: dict[str, str] = {}
        for fk, fv in value.items():
            if isinstance(fk, str) and isinstance(fv, str):
                tmpl[fk] = fv
        out[key] = tmpl
    return out


def _template_for(category: str, templates: dict[str, dict[str, str]]) -> dict[str, str]:
    """取 category 模板；缺则走 _default 兜底；再缺则硬编码通用兜底，绝不崩。"""
    tmpl = templates.get(category) or templates.get(_DEFAULT_TEMPLATE_KEY)
    if tmpl:
        return tmpl
    return {
        "title": "协查函",
        "recipient_hint": "受文机关为据线索推导的候选机构",
        "target_desc": "涉案样本中提取的调证标的",
        "evidence_lead_in": "建议依法调取以下材料：",
    }


# 五层归因置信度 / edge 档位 → 中文。
_CONF_CN = {"high": "高", "medium": "中", "low": "低", "unknown": "未知"}
_EDGE_TIER_CN = {"confirmed": "确认", "probable": "较可能", "possible": "可能", "clustered": "聚类"}
# 调证函里每个标的最多展示的落地 IP 数（防 CDN 多 IP 把文书撑爆；完整见 report.json）。
_MAX_ATTR_IPS = 5


def _conf_cn(layer: dict[str, Any]) -> str:
    return _CONF_CN.get(str(layer.get("confidence") or "unknown"), "未知")


def _sub_dict(d: dict[str, Any], key: str) -> dict[str, Any]:
    """取子 dict（非 dict → 空 dict）。集中做类型收窄，供渲染层安全 .get，绝不抛。"""
    v = d.get(key)
    return v if isinstance(v, dict) else {}


def _attribution_index(report: dict[str, Any]) -> dict[tuple[str, str], dict[str, Any]]:
    """从 ``report['endpoints']`` 建 ``{(kind, 归一化 value): attribution}``（仅含真有五层归因的端点）。

    ★键必须走 :func:`infra.match_key`（IP 剥 ``:port/proto``）：Lead 值形如
      ``198.51.100.7:31861/tcp``，Endpoint 是裸 IP。此前按原值精确匹配，于是**恰恰是 pcap 实测
      到的真后端**——最该在调证函里写清归属的那个——永远关联不上五层归属链，正文只剩空壳。
      kind 一并入键，防域名与 IP 字面撞车。坏形状容错、绝不抛。

    ``kind`` 缺失/非串的端点（手工编辑过的 report.json、旧产物）**不丢**：改挂在通配 kind ``""``
    下、值只小写不剥端口（不知 kind 就无从判断该不该剥）。查找先精确后通配——归因是"这个标的
    归谁"的关键信息，宁可靠通配捞回来，也不能因为少个字段就静默消失。
    """
    index: dict[tuple[str, str], dict[str, Any]] = {}
    if not isinstance(report, dict):
        return index
    endpoints = report.get("endpoints")
    if not isinstance(endpoints, list):
        return index
    for ep in endpoints:
        if not isinstance(ep, dict):
            continue
        value = ep.get("value")
        kind = ep.get("kind")
        enr = ep.get("enrichment")
        if not (isinstance(value, str) and isinstance(enr, dict)):
            continue
        att = enr.get("attribution")
        if not isinstance(att, dict):
            continue
        ips = att.get("ips")
        # 仅域名级投影（CNAME/分发标签或正向核验运营主体，ips 为空）同样是真归因，不得丢。
        dep = att.get("domain_edge_provider")
        dom_op = att.get("service_operator")
        has_dom_op = isinstance(dom_op, dict) and bool(dom_op.get("name"))
        if not ((isinstance(ips, list) and ips) or (isinstance(dep, dict) and dep.get("name")) or has_dom_op):
            continue
        # 源站候选人工复核：缓存/原始 attribution 里自带的 origin_candidate_review 一律丢弃，
        # 只采纳 project_origin_candidate_review 现算的脱敏摘要（序号+枚举来源或报告绑定摘要），
        # 且仅附在已有 CDN/分发证据的同一端点上；不新建受文机关/文书，不读原始候选字段。
        from fxapk.core.origin_projection import ORIGIN_REVIEW_KEY, project_origin_candidate_review

        if ORIGIN_REVIEW_KEY in att:
            att = {k: v for k, v in att.items() if k != ORIGIN_REVIEW_KEY}
        raw_meta = report.get("meta")
        review = project_origin_candidate_review(
            enr,
            meta=raw_meta if isinstance(raw_meta, dict) else None,
            endpoint_value=value,
        )
        if review is not None and _has_edge_evidence(att):
            att = {**att, ORIGIN_REVIEW_KEY: review}
        if isinstance(kind, str) and kind.strip():
            index[(kind.strip().lower(), infra.match_key(kind, value))] = att
        else:
            index[("", value.strip().lower())] = att
    return index


def _has_edge_evidence(att: dict[str, Any]) -> bool:
    dep = att.get("domain_edge_provider")
    if isinstance(dep, dict) and dep.get("name"):
        return True
    ips = att.get("ips")
    return isinstance(ips, list) and any(
        isinstance(layer, dict) and isinstance(layer.get("edge_provider"), dict)
        and layer["edge_provider"].get("name")
        for layer in ips
    )


def _edge_provider_names(att: dict[str, Any]) -> set[str]:
    """已有边缘服务商名 + 其显式绑定的 request_target（域名级与逐 IP），归一后返回。"""
    names: set[str] = set()
    edges: list[Any] = [att.get("domain_edge_provider")]
    ips = att.get("ips")
    for layer in ips if isinstance(ips, list) else ():
        edges.append(layer.get("edge_provider") if isinstance(layer, dict) else None)
    for edge in edges:
        if not isinstance(edge, dict):
            continue
        for key in ("name", "request_target"):
            if isinstance(edge.get(key), str):
                names.add(edge[key])
    return {n for n in (_norm_party(x) for x in names) if n}


#: 受文机关里允许出现在服务商名之后的固定通用称谓（整词，空格分隔）；其余一律视为不匹配。
_RECIPIENT_ROLE_SUFFIXES = frozenset({"服务商"})
#: core/leads.py 的 _domain_lead/_ip_lead 生成的固定受文机关前缀（归一后），及候选变体的固定尾注。
_PIPELINE_EDGE_PREFIX = "cdn / 分发服务商："
_PIPELINE_EDGE_CANDIDATE_PREFIX = "cdn / 分发服务商候选："
_PIPELINE_LEGAL_ENTITY_SUFFIX = "（需核实法定主体）"


def _norm_party(name: str) -> str:
    return " ".join(_strip_empty_parens(name).split()).casefold()


def _pipeline_recipient_party(norm: str) -> str:
    """从流水线固定受文机关形态取出服务商名；非这些形态 → 空串。不做子串/近似匹配。"""
    if norm.startswith(_PIPELINE_EDGE_PREFIX):
        return norm[len(_PIPELINE_EDGE_PREFIX):].strip()
    # 候选变体由 _domain_lead 以「{原受文}；CDN / 分发服务商候选：X」追加在末段。
    tail = norm.rsplit("；", 1)[-1].strip()
    if tail.startswith(_PIPELINE_EDGE_CANDIDATE_PREFIX):
        party = tail[len(_PIPELINE_EDGE_CANDIDATE_PREFIX):].strip()
        if party.endswith(_PIPELINE_LEGAL_ENTITY_SUFFIX):
            party = party[: -len(_PIPELINE_LEGAL_ENTITY_SUFFIX)].strip()
        return party
    return ""


def _recipient_is_edge_provider(recipient: Any, att: dict[str, Any]) -> bool:
    """受文机关须与已有 CDN/分发边缘服务商名或其显式 request_target 精确匹配。

    接受：裸名（大小写/空白归一，可带固定称谓后缀）或 core/leads.py 生成的固定
    「CDN / 分发服务商：」「CDN / 分发服务商候选：」形态；不做子串/近似/别名匹配。
    """
    if not isinstance(recipient, str):
        return False
    names = _edge_provider_names(att)
    if not names:
        return False
    norm = _norm_party(recipient)
    if norm in names:
        return True
    party = _pipeline_recipient_party(norm)
    if party:
        return party in names
    head, _, tail = norm.rpartition(" ")
    return bool(head) and tail in _RECIPIENT_ROLE_SUFFIXES and head in names


_REVIEW_BASIS_CN = {"manual": "人工复核", "authorized": "经授权复核"}
ORIGIN_REVIEW_HEADING = "## 源站候选引用（未核验）"
ORIGIN_REVIEW_GAP = "- 本节所列申报引用记录（如有）均未提供可核验来源、绑定或授权（不影响另行独立核验的源站结论）。"
ORIGIN_REVIEW_BINDING = "- 申报的复核依据、引用序号与来源类型均为自述元数据：原始记录/来源绑定及授权均未核验，不作为证据。"
ORIGIN_REVIEW_NOTICE = (
    "本节不表明存在或不存在任何源站候选或线索；如有源站线索，均须独立核验，"
    "并依法对照 CDN/托管方的源站配置与访问日志核实后方可采用；本节不披露任何候选地址或主机名。"
)


def _render_origin_review(attribution: dict[str, Any] | None) -> list[str]:
    """渲染源站候选复核摘要（报告绑定或未核验 gap-only，不泄露未核验原始候选地址）；无摘要 → 空 list。"""
    review = attribution.get("origin_candidate_review") if isinstance(attribution, dict) else None
    if not isinstance(review, dict):
        return []
    from fxapk.core.origin_projection import _REVIEW_MAX_REFS

    basis = _REVIEW_BASIS_CN.get(_str_or_empty(review.get("review_basis")))
    if basis is None:
        return []
    if review.get("source_binding") == "report_bound" and review.get("status") in {"candidate_matched", "confirmed"}:
        status_cn = "源站已确认" if review.get("status") == "confirmed" else "源站候选匹配"
        bound_count = review.get("bound_reference_count")
        lines = [
            "## 源站候选核验引用（报告绑定）",
            "",
            f"- 复核依据：{basis}；核验状态：{status_cn}（source_binding=report_bound）",
        ]
        if type(bound_count) is int and 0 < bound_count <= _REVIEW_MAX_REFS:
            lines.append(f"- 报告绑定核验引用：{bound_count} 条")
        if review.get("truncated") is True:
            lines.append("- （申报引用已按上限截断）")
        return lines
    lines = [ORIGIN_REVIEW_HEADING, "", f"- 申报复核依据（未核验）：{basis}", ORIGIN_REVIEW_GAP,
             ORIGIN_REVIEW_BINDING]
    count = review.get("unbound_reference_count")
    if type(count) is int and 0 < count <= _REVIEW_MAX_REFS:
        lines.append(f"- 未绑定的申报引用：{count} 条（不列明细）")
    if review.get("truncated") is True:
        lines.append("- （申报引用已按上限截断）")
    lines.append(f"- {ORIGIN_REVIEW_NOTICE}")
    return lines


#: 五层归属链里「实际运营者」那一层的未知兜底值。★仅当无三类正向实证时展示，
#: 绝不从基础设施归属推断，防止读者把基础设施持有方当成 App 运营者。
SERVICE_OPERATOR_ROW: tuple[str, str] = (
    "实际运营者",
    "未知（★不从基础设施归属推断，须另行落查）",
)
_OPERATOR_SOURCE_CN: dict[str, str] = {
    "subpoena_return": "调证回执（哈希绑定核验）",
    "tls_certificate_ov_ev": "OV/EV TLS 证书",
    "icp_filing": "ICP 备案主体",
}


def _service_operator_row(
    op: Any, escape: Callable[[str], str] | None = None
) -> tuple[str, str]:
    """仅接受通过共享证明校验的 service_operator；其余一律回落 SERVICE_OPERATOR_ROW。"""
    from fxapk.core.attribution import validate_verified_service_operator

    validated = validate_verified_service_operator(op)
    if validated is None:
        return SERVICE_OPERATOR_ROW
    name = str(validated["name"])
    source = str(validated["source"])
    esc = escape or (lambda s: s)
    src_label = _OPERATOR_SOURCE_CN[source]
    if source == "tls_certificate_ov_ev":
        cert_type = _str_or_empty(validated.get("cert_type")).strip()
        if cert_type in {"OV", "EV"}:
            src_label = f"{cert_type} TLS 证书"
    extras: list[str] = [src_label, f"置信{_conf_cn(validated)}"]
    if source == "icp_filing":
        lic = _str_or_empty(validated.get("license_no")).strip()
        if lic:
            extras.append(f"备案号 {esc(lic)}")
    elif source == "subpoena_return":
        rid = _str_or_empty(validated.get("return_id")).strip()
        if rid:
            extras.append(f"回执 {esc(rid)}")
    return ("实际运营者", f"{esc(name)}（{'，'.join(extras)}）")


def ip_chain_view(
    layer: dict[str, Any], escape: Callable[[str], str] | None = None
) -> tuple[str, tuple[tuple[str, str], ...]] | None:
    """把单个落地 IP 的五层拆成**出口中性**的 ``(ip, ((标签, 值), ...))``；坏输入 → ``None``。

    这是五层归属链字句的唯一事实源，本模块与 HTML 报告共用（此前只有本模块有，报告出口 0 命中）。
    未知层一律显式标注（"未知" / "未识别专属特征" / "待结案 RDAP 补全"）——留空会被读成"没这一层"。

    ``escape`` 由出口注入，用来中性化 RDAP/ASN org 名等**外部数据**：markdown 出口传
    :func:`_md_safe`；HTML 出口传 ``None``（Jinja2 autoescape 在渲染时转义，此处再转会双重转义）。
    标签与"未知"等字面是本模块自己的常量，不经 escape。
    """
    if not isinstance(layer, dict):
        return None
    esc = escape or (lambda s: s)
    rows: list[tuple[str, str]] = []

    rh = _sub_dict(layer, "resource_holder")
    rh_name = _strip_empty_parens(_str_or_empty(rh.get("name")))
    if rh_name:
        src = esc(_strip_empty_parens(_str_or_empty(rh.get("source"))) or "RDAP")
        rows.append(("资源登记方", f"{esc(rh_name)}（{src}，置信{_conf_cn(rh)}）"))
    elif rh.get("deferred") == "case_close":
        # ★analyze 阶段域名解析 IP 未查 IP-RDAP（结案逐个补）。显式标注"待补"而非笼统「未知」，
        #   免得读者把「未查询」与结案后真正的「查无登记方」（走下面 else 的未知）混同。
        rows.append(("资源登记方", "待结案 RDAP 补全（analyze 阶段未逐 IP 查询）"))
    else:
        rows.append(("资源登记方", "未知"))

    on = _sub_dict(layer, "origin_network")
    asn = on.get("asn")
    if isinstance(asn, int):
        org = _strip_empty_parens(_str_or_empty(on.get("organization")))
        cat = _strip_empty_parens(_str_or_empty(on.get("category")))
        org_part = f" {esc(org)}" if org else ""
        cat_part = f"，{esc(cat)}" if cat and cat != "unknown" else ""
        rows.append(("网络运营方(BGP ASN)", f"AS{asn}{org_part}{cat_part}（置信{_conf_cn(on)}）"))
    else:
        rows.append(("网络运营方(BGP ASN)", "未知"))

    hp = _sub_dict(layer, "hosting_provider")
    hp_name = _strip_empty_parens(_str_or_empty(hp.get("name")))
    if hp_name:
        role = esc(_strip_empty_parens(_str_or_empty(hp.get("role"))))
        hp_parts = [p for p in (role, f"置信{_conf_cn(hp)}") if p]
        rows.append(
            ("托管商/IDC", f"{esc(hp_name)}（{'，'.join(hp_parts)}）" if hp_parts else esc(hp_name))
        )
    else:
        rows.append(("托管商/IDC", "未知"))

    edge = _sub_dict(layer, "edge_provider")
    edge_name = _strip_empty_parens(_str_or_empty(edge.get("name")))
    if edge_name:
        tier = _EDGE_TIER_CN.get(str(edge.get("tier") or ""), "")
        role = esc(_strip_empty_parens(_str_or_empty(edge.get("role"))))
        edge_parts = [p for p in (role, tier) if p]
        rows.append(
            ("边缘/CDN/代理", f"{esc(edge_name)}（{'，'.join(edge_parts)}）" if edge_parts else esc(edge_name))
        )
    else:
        rows.append(("边缘/CDN/代理", "未识别专属特征"))

    rows.append(_service_operator_row(_sub_dict(layer, "service_operator"), escape=escape))
    return esc(_str_or_empty(layer.get("ip")).strip()), tuple(rows)


#: 归属链小标题字句（出口中性）。两个出口都必须带「勿据此认定 App 运营者」这半句。
ATTRIBUTION_CHAIN_HEADING: str = "基础设施归属链（待核，按落地 IP 分层，勿据此认定 App 运营者）："


def attribution_chain_view(
    attribution: dict[str, Any], escape: Callable[[str], str] | None = None
) -> tuple[list[tuple[str, tuple[tuple[str, str], ...]]], int]:
    """把端点五层归因拆成 ``([每个落地 IP 的 ip_chain_view, ...], 未展示的 IP 数)``。

    出口中性、且**限长在此统一施加**（:data:`_MAX_ATTR_IPS`）：CDN 动辄几十个解析 IP，
    本模块与 HTML 报告都会被撑爆。放在这里而不是各出口自己截，是为了两个出口的"另有 N 个"
    口径一致——否则一处截 5 一处不截，同一份归因在两个产物里数量不同。

    空/坏输入 → ``([], 0)``，绝不抛（本模块铁律）。
    """
    if not isinstance(attribution, dict):
        return [], 0
    ips = attribution.get("ips")
    if not isinstance(ips, list) or not ips:
        return [], 0
    # 只计有非空 IP 的落地记录（空 dict 等坏元素不占限长额度、不渲染垃圾）。
    valid = [x for x in ips if isinstance(x, dict) and _str_or_empty(x.get("ip")).strip()]
    if not valid:
        return [], 0
    views = []
    for layer in valid[:_MAX_ATTR_IPS]:
        view = ip_chain_view(layer, escape=escape)
        if view is not None:
            views.append(view)
    return views, len(valid) - min(len(valid), _MAX_ATTR_IPS)


def _render_attribution_chain(attribution: dict[str, Any]) -> list[str]:
    """把端点五层归因渲染成本模块「基础设施归属链」段的 markdown 行；空/坏输入 → 空 list，绝不抛。"""
    views, remaining = attribution_chain_view(attribution, escape=_md_safe)
    if not views:
        dep = attribution.get("domain_edge_provider") if isinstance(attribution, dict) else None
        dom_op = attribution.get("service_operator") if isinstance(attribution, dict) else None
        op_label, op_value = _service_operator_row(dom_op, escape=_md_safe)
        dep_name = _strip_empty_parens(_str_or_empty(dep.get("name"))) if isinstance(dep, dict) else ""
        if not dep_name:
            if op_value == SERVICE_OPERATOR_ROW[1]:
                return []
            return [
                f"**{ATTRIBUTION_CHAIN_HEADING}**",
                "",
                f"- {op_label}：{op_value}",
                "",
            ]
        dep_role = _strip_empty_parens(_str_or_empty(dep.get("role"))) if isinstance(dep, dict) else ""
        dep_tier = _EDGE_TIER_CN.get(str(dep.get("tier") or ""), "") if isinstance(dep, dict) else ""
        details = [part for part in (_md_safe(dep_role) if dep_role else "", dep_tier) if part]
        detail_tail = (
            f"（{'，'.join(details)}；边缘产品非源站、非实际运营者）"
            if details
            else "（边缘产品非源站、非实际运营者）"
        )
        return [
            f"**{ATTRIBUTION_CHAIN_HEADING}**",
            "",
            f"- 域名级边缘/CDN/分发：{_md_safe(dep_name)}{detail_tail}",
            f"  - {op_label}：{op_value}",
            "",
        ]
    lines = [f"**{ATTRIBUTION_CHAIN_HEADING}**", ""]
    for ip, rows in views:
        lines.append(f"- 落地 IP `{ip}`：" if ip else "- 落地 IP（未知）：")
        lines.extend(f"  - {label}：{value}" for label, value in rows)
    if remaining > 0:
        lines.append(f"- （另有 {remaining} 个解析 IP 未列，完整见 report.json 的 enrichment.attribution）")
    lines.append("")
    return lines


def _has_deferred_resource_holder(attribution: dict[str, Any] | None) -> bool:
    """归属链里是否存在 analyze 阶段延迟至结案再补 RDAP 的落地 IP。"""
    if not isinstance(attribution, dict):
        return False
    ips = attribution.get("ips")
    if not isinstance(ips, list):
        return False
    for layer in ips:
        if not isinstance(layer, dict):
            continue
        rh = _sub_dict(layer, "resource_holder")
        if not _str_or_empty(rh.get("name")).strip() and rh.get("deferred") == "case_close":
            return True
    return False


def _actionable_next_steps(
    *,
    shape_uncertain: bool,
    masquerade_warning: str,
    manual_restore_warning: str,
    has_edge: bool,
    has_deferred_rdap: bool,
    has_evidence_refs: bool,
    is_subpoena_hop: bool = False,
    subpoena_hop_verified: bool = False,
) -> list[str]:
    """按既有门控与归因状态生成简明、不扩 scope 的发函前核验下一步。"""
    steps: list[str] = [
        "按涉案时间窗与时区核对候选受文机关、标的及最小必要调取范围，依法定程序审核签发。",
    ]
    if is_subpoena_hop:
        if subpoena_hop_verified:
            steps.append(
                "本标的系哈希绑定核验通过的调证回执待办下一跳，发函前请依法定程序核对受文主体与涉案时间窗。"
            )
        else:
            steps.append(
                "本标的系离线调证回执确认的待办下一跳（回执来源未经独立认证），发函前须人工核验本地回执原件、链路绑定与受文主体。"
            )
    if manual_restore_warning:
        steps.append("发函前先复核报告中的人工放行依据是否成立，确认后再决定是否签发。")
    if shape_uncertain:
        steps.append("发函前先人工核实该值确为涉案网络地址而非版本号或序号。")
    if masquerade_warning:
        steps.append("按上述真实连接地址与端口核查，切勿向被冒用 SNI 域名持有方发函。")
    if has_edge:
        steps.append(
            "边缘/CDN 仅作为分发侧调证入口；未独立核实回源配置与日志前，不得将边缘节点写作源站或实际运营者。"
        )
    if has_deferred_rdap:
        steps.append(
            "发函前建议在授权范围内执行结案复核以补全逐 IP 的 RDAP 登记信息，再核对具体受文主体。"
        )
    if has_evidence_refs:
        steps.append("对照上方样本内证据锚点与原报告结构化字段完成复核后，再正式发出。")
    return steps


_SUBPOENA_HOP_TRUST_STATUSES = frozenset(
    {"hash_bound_verified", "custody_hash_matched", "local_bytes_verified", "unverified"}
)
_SUBPOENA_HOP_SHA256_RE = re.compile(r"^[0-9a-fA-F]{1,64}$")
_SUBPOENA_HOP_PUBLIC_KEYS: tuple[str, ...] = (
    "return_id",
    "hop_id",
    "chain_hop_index",
    "issuing_provider",
    "parent_target",
    "source_sha256",
    "trust_status",
    "independently_authenticated",
)


def _public_str(value: Any) -> str:
    """只接受 str 并去首尾空白；非 str（如 Path/dict/list）一律归空，绝不隐式字符串化。"""
    return value.strip() if isinstance(value, str) else ""


def _project_subpoena_hop(raw: Any) -> dict[str, Any] | None:
    """按公开白名单投影内部核验的回执下一跳溯源；绝不序列化原始输入字典或本地路径。"""
    if not isinstance(raw, dict):
        return None
    return_id = _public_str(raw.get("return_id"))
    hop_id = _public_str(raw.get("hop_id"))
    if not (return_id or hop_id):
        return None
    raw_index = raw.get("chain_hop_index")
    chain_hop_index = (
        raw_index
        if isinstance(raw_index, int) and not isinstance(raw_index, bool) and raw_index >= 0
        else 0
    )
    issuing_provider = _public_str(raw.get("issuing_provider"))
    raw_parent = raw.get("parent_target")
    parent_target: dict[str, str] = {}
    if isinstance(raw_parent, dict):
        parent_kind = _public_str(raw_parent.get("kind")).lower()
        parent_value = _public_str(raw_parent.get("value"))
        if parent_kind or parent_value:
            parent_target = {"kind": parent_kind, "value": parent_value}
    raw_sha = _public_str(raw.get("source_sha256")).lower()
    source_sha256 = raw_sha if _SUBPOENA_HOP_SHA256_RE.fullmatch(raw_sha) else ""
    raw_trust = _public_str(raw.get("trust_status"))
    if not raw_trust:
        trust_status = "local_bytes_verified"
    elif raw_trust in _SUBPOENA_HOP_TRUST_STATUSES:
        trust_status = raw_trust
    else:
        trust_status = "unverified"
    verified_auth = bool(
        raw.get("independently_authenticated") is True and trust_status == "hash_bound_verified"
    )
    projected: dict[str, Any] = {
        "return_id": return_id,
        "hop_id": hop_id,
        "chain_hop_index": chain_hop_index,
        "issuing_provider": issuing_provider,
        "parent_target": parent_target,
        "source_sha256": source_sha256,
        "trust_status": trust_status,
        "independently_authenticated": verified_auth,
    }
    return {key: projected[key] for key in _SUBPOENA_HOP_PUBLIC_KEYS}


def _confirmed_hop_to_lead(hop: dict[str, Any]) -> dict[str, Any]:
    """把已通过本地核验的待办回执下一跳转为既有套打路径的 Lead 字典（纯离线）。"""
    target_kind = _str_or_empty(hop.get("target_kind")).strip().lower()
    category = "IP" if target_kind == "ip" else "DOMAIN"
    hop_meta = _project_subpoena_hop(hop) or {}
    return_id = _public_str(hop_meta.get("return_id"))
    hop_id = _public_str(hop_meta.get("hop_id"))
    hop_index = hop_meta.get("chain_hop_index", 0)
    source_sha256 = _public_str(hop_meta.get("source_sha256"))
    return {
        "category": category,
        "value": _str_or_empty(hop.get("target_value")).strip(),
        "subject": _str_or_empty(hop.get("provider_hint")).strip() or None,
        "where_to_request": _str_or_empty(hop.get("where_to_request")).strip(),
        "evidence_to_obtain": _str_list(hop.get("evidence_to_obtain")),
        "advice": _ADVICE_INVESTIGATE,
        "source_refs": [
            {
                "source": "subpoena-return",
                "location": (
                    f"subpoena-return:{return_id}#hop-{hop_index}:{hop_id}"
                    f":sha256={source_sha256[:16]}"
                ),
                "evidence_id": f"subpoena-{return_id}-{hop_id}",
                "scope": "case_evidence",
            }
        ],
    }


def _render_subpoena_hop_section(hop_meta: dict[str, Any]) -> list[str]:
    """渲染离线回执下一跳的溯源与核验状态提示。"""
    return_id = _md_safe(_str_or_empty(hop_meta.get("return_id")))
    hop_id = _md_safe(_str_or_empty(hop_meta.get("hop_id")))
    hop_index = hop_meta.get("chain_hop_index")
    issuing = _md_safe(_str_or_empty(hop_meta.get("issuing_provider")))
    parent = hop_meta.get("parent_target")
    parent_kind = _md_safe(_str_or_empty(parent.get("kind"))) if isinstance(parent, dict) else ""
    parent_val = _md_safe(_str_or_empty(parent.get("value"))) if isinstance(parent, dict) else ""
    sha_prefix = _code_safe(_str_or_empty(hop_meta.get("source_sha256"))[:16])
    trust_status = _code_safe(_str_or_empty(hop_meta.get("trust_status")) or "local_bytes_verified")
    if hop_meta.get("independently_authenticated") is True and trust_status == "hash_bound_verified":
        return [
            "## 离线回执链路溯源（哈希绑定核验通过）",
            "",
            f"- 回执标识：{return_id}（第 {hop_index} 跳，跳次项 {hop_id}）",
            f"- 上游出具方：{issuing}",
            f"- 上游标的：{parent_kind}:{parent_val}",
            f"- 本地回执原件 SHA-256（前 16 位）：`{sha_prefix}`（`{trust_status}`）",
            "- **核验状态：哈希绑定核验通过（hash_bound_verified / independently_authenticated=true）**；"
            "本地回执原件字节、清单与基线报告摘要均已绑定封签，发函前请依法定程序审核受文机关与涉案时间窗。",
            "",
        ]
    return [
        "## 离线回执链路溯源（本地核验，未经独立认证）",
        "",
        f"- 回执标识：{return_id}（第 {hop_index} 跳，跳次项 {hop_id}）",
        f"- 上游出具方（自述，未经独立认证）：{issuing}",
        f"- 上游标的：{parent_kind}:{parent_val}",
        f"- 本地回执原件 SHA-256（前 16 位）：`{sha_prefix}`（`{trust_status}`）",
        "- **独立认证状态：未独立认证（independently_authenticated=false）**；"
        "清单自述不构成独立认证，且不提升案件闭环状态，发函前须经授权人员人工核验回执原件、受文机关与涉案时间窗。",
        "",
    ]


def _build_body_md(
    *,
    template: dict[str, str],
    recipient: str,
    target: str,
    subject: str,
    evidence_items: list[str],
    evidence_refs: list[str],
    attribution_lines: list[str] | None = None,
    shape_uncertain: bool = False,
    masquerade_warning: str = "",
    manual_restore_warning: str = "",
    next_steps: list[str] | None = None,
) -> str:
    """套打 markdown 正文：顶部固定免责声明 → 受文机关 → 标的 → 待调取证据 → 出处 → 核验下一步。"""
    title = template.get("title", "协查函")
    recipient_hint = template.get("recipient_hint", "")
    target_desc = template.get("target_desc", "")
    evidence_lead_in = template.get("evidence_lead_in", "建议依法调取以下材料：")

    lines: list[str] = []
    # 1) 顶部显著免责（固定，最先出现）
    lines.append(f"> {DISCLAIMER}")
    lines.append("")
    # 1.4) 人工放行警示——与形态存疑同级、同样排在标题之前。★这是最危险的那个消费面：
    #      这条线索本已被自动判据压住、不该套打，是**人**把它放回来的。不写在正文里，
    #      一份外观完全正常的文书就掩盖了「放行依据是谁给的、核没核实过」这件事。
    if manual_restore_warning:
        lines.append(f"> {manual_restore_warning}")
        lines.append("")
    # 1.5) 标的形态存疑警示——必须在标题与受文机关之前：这封函要不要发，取决于它。
    if shape_uncertain:
        lines.append(f"> {SHAPE_UNCERTAIN_WARNING}")
        lines.append("")
    # 1.6) SNI 伪装警示——同样在受文机关之前：它决定这封函**不该发给谁**。
    if masquerade_warning:
        lines.append(f"> {masquerade_warning}")
        lines.append("")
    # 2) 标题
    lines.append(f"# {title}（标的：{target}）")
    lines.append("")
    # 3) 受文机关
    lines.append(f"**受文机关（候选）：** {recipient}")
    if recipient_hint:
        lines.append("")
        lines.append(recipient_hint)
    lines.append("")
    # 4) 标的归属（ICP/RDAP 域名注册方 = 公司/人）
    if subject:
        lines.append(f"**标的归属（待核）：** {subject}")
        lines.append("")
    # 4.5) 基础设施归属链（五层不塌缩：资源登记方→ASN→托管→边缘→运营者）——与"标的归属"互补，
    #      前者是域名注册方，后者是"IP 落在谁的网段/经谁家 CDN"。已在渲染层各自 _md_safe 转义。
    if attribution_lines:
        lines.extend(attribution_lines)
    lines.append(f"**调证标的：** {target}")
    if target_desc:
        lines.append("")
        lines.append(target_desc)
    lines.append("")
    # 5) 待调取证据清单
    lines.append(f"## 拟调取证据\n\n{evidence_lead_in}")
    lines.append("")
    for item in evidence_items:
        lines.append(f"- {_md_collapse(item)}")  # 静态文案，折叠空白防结构注入
    lines.append("")
    # 6) 证据出处（可回溯锚点）
    if evidence_refs:
        lines.append("## 证据出处（样本内锚点）")
        lines.append("")
        for ref in evidence_refs:
            lines.append(f"- `{_code_safe(ref)}`")  # location 样本派生，中和反引号防 code span 逃逸
        lines.append("")
    # 7) 发函前简明核验下一步（不改证据范围、不新增受文机关）
    if next_steps:
        lines.append("## 核验与发函下一步")
        lines.append("")
        for step in next_steps:
            lines.append(f"- {_md_collapse(step)}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


_UTC8 = timezone(timedelta(hours=8))
OBSERVATION_WINDOW_HEADING = "## 观测时间窗与时钟校准"


def _utc8_stamp(value: int | float) -> str | None:
    try:
        return datetime.fromtimestamp(int(value), tz=_UTC8).strftime("%Y-%m-%d %H:%M:%S")
    except (OverflowError, OSError, ValueError):
        logger.debug("观测时间无法换算 UTC+8，已跳过：%r", value)
        return None


def _observation_window_lines(
    lead: dict[str, Any], clock_skew_ms: object, windows: list[BusinessWindow] | None = None,
) -> list[str]:
    """线索证据观测时刻的起止（UTC+8，整数秒）与采集设备时钟偏移。只渲染进本地文书。"""
    stamps: dict[int, str] = {}
    for ref in lead.get("source_refs") or []:
        value = ref.get("observed_at") if isinstance(ref, dict) else None
        if not (isinstance(value, (int, float)) and not isinstance(value, bool) and value >= 0):
            continue
        if stamp := _utc8_stamp(value):
            stamps[int(value)] = stamp

    window = f"{stamps[min(stamps)]} 至 {stamps[max(stamps)]}（UTC+8）" if stamps else "未记录观测时间"
    skew = f"{clock_skew_ms} ms" if type(clock_skew_ms) is int else "未测量"
    if windows is not None:
        window += "，仅统计本线索来源引用的观测时刻。"
        skew += "（设备减宿主机，报告级记录，未据此校正各轮时间）"
    lines = [OBSERVATION_WINDOW_HEADING, "", f"- 观测时间窗：{window}", f"- 采集设备时钟偏移: {skew}"]
    if windows is None:
        return lines
    from fxapk.core.lead_review import MAX_REFS

    rendered: list[str] = []
    for event in sorted(set(windows)):
        start, end = _utc8_stamp(event.start), _utc8_stamp(event.end)
        if start and end:
            label = f" · {event.source}" if event.source in ("floor", "ecapture") else ""
            rendered.append(f"- 已核同连接双向业务窗口（{event.round_name} · {event.variant}{label}）："
                            f"{start} 至 {end}（UTC+8）")
    lines.extend(rendered[:MAX_REFS])
    if not rendered:
        lines.append("- 同连接业务窗口：来源未绑定或时间无法换算，请回查运行记录。")
    if len(rendered) > MAX_REFS:
        lines.append(f"- 另有 {len(rendered) - MAX_REFS} 个窗口，可按本条复核编号回查 report-review JSON 的 observations。")
    return lines


def _lead_to_letter(
    lead: dict[str, Any],
    templates: dict[str, dict[str, str]],
    attr_index: dict[tuple[str, str], dict[str, Any]] | None = None,
    restored_index: set[tuple[str, str, str]] | None = None,
    *,
    _verified_subpoena_hop: dict[str, Any] | None = None,
    clock_skew_ms: object = None,
    business_windows: list[BusinessWindow] | None = None,
) -> dict[str, Any]:
    """把单条可办案化 Lead 套打成文书 dict（字段见模块 docstring）。

    ``attr_index``：``{(kind, 归一化 value): 五层归因}``（见 _attribution_index）。按 Lead 的
    category+value 同法归一化后关联，套进正文「基础设施归属链」段并作结构化字段 ``attribution``
    回带。缺/无匹配 → 不渲染该段。
    """
    category = _str_or_empty(lead.get("category"))
    recipient = _strip_empty_parens(_str_or_empty(lead.get("where_to_request")))
    target = _str_or_empty(lead.get("value"))
    subject = _strip_empty_parens(_str_or_empty(lead.get("subject")))
    evidence_items = _str_list(lead.get("evidence_to_obtain"))
    evidence_refs = _evidence_refs(lead)
    template = _template_for(category, templates)

    # 关联用原始 value 且须为 str（endpoint 侧同样要求 str）——不字符串化，避免 123 与 "123" 串号。
    # 归一化与 _attribution_index 建键时同一把钥匙（IP 剥 :port/proto），否则实测后端关联不上。
    raw_value = lead.get("value")
    attribution = None
    if isinstance(attr_index, dict) and isinstance(raw_value, str):
        attribution = attr_index.get((category.strip().lower(), infra.match_key(category, raw_value)))
        if attribution is None:  # 端点侧缺 kind 时的通配兜底（见 _attribution_index）
            attribution = attr_index.get(("", infra.match_key(category, raw_value)))
    # 源站候选摘要仅给受文机关即已有 CDN/分发边缘服务商的文书；其他受文机关正文与结构化
    # attribution 均不带该摘要（不改受文机关/出函资格）。
    if (isinstance(attribution, dict) and "origin_candidate_review" in attribution
            and not _recipient_is_edge_provider(recipient, attribution)):
        attribution = {k: v for k, v in attribution.items() if k != "origin_candidate_review"}
    attribution_lines = _render_attribution_chain(attribution) if isinstance(attribution, dict) else []
    # 形态存疑：判定靠外部佐证而非样本内的地址性证据，正文顶部要显著警示（见 Lead.shape_uncertain）。
    shape_uncertain = bool(lead.get("shape_uncertain"))
    # SNI 伪装：正文顶部要警示"别发给被冒用的那家公司"（见 Lead.sni_masquerade）。
    masquerade = _str_list(lead.get("sni_masquerade"))
    masquerade_warning = sni_masquerade_warning(masquerade)
    # 人工放行：这条本已被自动判据压住、不该走到本出口，是人放回来的。必须写进正文。
    restored_sources = sorted(restored_sources_for(lead, restored_index or set()))
    restore_warning = manual_restore_warning(restored_sources)

    # 绝不采信 report payload 里的 lead["_subpoena_hop"]；回执溯源仅来自内部已核验路径显式传入的私有关键字。
    hop_meta = _project_subpoena_hop(_verified_subpoena_hop)
    next_steps = _actionable_next_steps(
        shape_uncertain=shape_uncertain,
        masquerade_warning=masquerade_warning,
        manual_restore_warning=restore_warning,
        has_edge=isinstance(attribution, dict) and _has_edge_evidence(attribution),
        has_deferred_rdap=_has_deferred_resource_holder(attribution),
        has_evidence_refs=bool(evidence_refs),
        is_subpoena_hop=hop_meta is not None,
        subpoena_hop_verified=bool(
            hop_meta is not None and hop_meta.get("independently_authenticated") is True
        ),
    )

    body_md = _build_body_md(
        template=template,
        recipient=_md_safe(recipient),
        target=_md_safe(target),
        subject=_md_safe(subject),
        evidence_items=evidence_items,
        evidence_refs=evidence_refs,
        attribution_lines=attribution_lines,
        shape_uncertain=shape_uncertain,
        masquerade_warning=masquerade_warning,
        manual_restore_warning=restore_warning,
        next_steps=next_steps,
    )
    if hop_meta is not None:
        hop_lines = _render_subpoena_hop_section(hop_meta)
        body_md = body_md.rstrip() + "\n\n" + "\n".join(hop_lines).rstrip() + "\n"
    # 厂商受理目录附录：只按受文机关离线匹配（subject 多为注册人/备案主体，母品牌/人名
    # 不是基础设施证据）；非基础设施类线索（CONTACT/凭据/签名等）不展开云/CDN/DNS 附录；
    # 目录每次套打只载一次。
    sdk_service = category.strip().upper() == "SDK_SERVICE"
    catalog_lines = catalog_appendix_lines(
        recipient,
        attribution if isinstance(attribution, dict) else None,
        catalog=_letter_catalog(),
        allow_infra=category.strip().upper() in _INFRA_LEAD_CATEGORIES,
        sms_service=(sdk_service and bool(_SMS_LABEL.search(target))),
        # SDK 线索的受文机关常是母公司（同一主体可能同时提供推送与统计），服务身份在标的名里。
        saas_target=target if sdk_service else "",
    )
    if catalog_lines:
        body_md = body_md.rstrip() + "\n\n" + "\n".join(catalog_lines).rstrip() + "\n"
    review_lines = (
        _render_origin_review(attribution)
        if category.strip().upper() in _INFRA_LEAD_CATEGORIES else []
    )
    if review_lines:
        body_md = body_md.rstrip() + "\n\n" + "\n".join(review_lines).rstrip() + "\n"
    # 时间窗与时钟校准放在全部附录之后（文书末尾）。
    time_lines = _observation_window_lines(lead, clock_skew_ms, business_windows)
    body_md = body_md.rstrip() + "\n\n" + "\n".join(time_lines) + "\n"
    return {
        # 结构化回带：消费方不必去正文里捞这句（与 sni_masquerade 同理）。
        "manually_restored": restored_sources,
        # 渲染面：未识别类别显式标注「（未识别类别）」（见 Lead.raw_category）；已知类别原样。
        # 模板/归因查找仍用上面的结构化 category，不受影响。
        "category": display_lead_category(category, lead.get("raw_category")),
        "subject": subject,  # 标的归属（公司/人）
        "recipient": recipient,  # 受文机关（取自 where_to_request）
        "target": target,  # 标的 = Lead.value
        "evidence_items": evidence_items,  # = evidence_to_obtain
        "evidence_refs": evidence_refs,  # evidence_id 优先、降级 source:location
        "attribution": attribution,  # 五层基础设施归属链（结构化，无匹配为 None）
        # 结构化回带：消费方（HTML/PDF/人工筛选）不必去正文里捞这句警示
        "shape_uncertain": shape_uncertain,
        "sni_masquerade": masquerade,  # 借用的域名（空列表=无伪装）
        "title": f"{template.get('title', '协查函')}（标的：{target}）",
        "body_md": body_md,
        **({"subpoena_hop": hop_meta} if hop_meta is not None else {}),
    }


def build_letters(report: dict[str, Any]) -> list[dict[str, Any]]:
    """遍历 report 的 leads，对可办案化的 Lead 生成文书草稿 dict 列表。

    Args:
        report: report.json 解析出的 dict。坏输入（非 dict、缺 leads、leads 非 list、
            元素非 dict）一律容错——返回空列表或跳过坏元素，绝不抛。

    Returns:
        文书 dict 列表（字段见模块 docstring）；无可办案化 Lead → 空列表。
    """
    if not isinstance(report, dict):
        return []
    raw_leads = report.get("leads")
    if raw_leads is not None and not isinstance(raw_leads, list):
        return []
    # This module consumes raw JSON dictionaries.  Never let a cached
    # ``advice=建议调证`` bypass Evidence.scope and become a real letter.
    # Projection is non-mutating and carries matching direct Endpoint refs
    # into network Leads for the valid case+batch scenario.
    report = filter_serialized_upload_report(report, project_upload(report.get("meta")))
    leads = project_serialized_leads(report)

    from fxapk.core.lead_review import ReviewIndex, compact
    from fxapk.core.subpoena_return import confirmed_pending_hops

    pending_hops = confirmed_pending_hops(report)
    if not leads and not pending_hops:
        return []

    reviews = ReviewIndex(report)
    templates = _load_templates()
    attr_index = _attribution_index(report)  # {端点 value: 五层归因}，按 Lead.value 关联进正文
    # 人工放行索引：文书正文要写「本条系人工放行」——最危险的消费面，必须显式。
    restored_index = restore_index(report.get("meta"))
    meta = report.get("meta")
    clock_skew_ms = meta.get("device_clock_skew_ms") if isinstance(meta, dict) else None
    pending_by_key: dict[tuple[str, str, str], dict[str, Any]] = {}
    for hop in pending_hops:
        hop_prov = _project_subpoena_hop(hop)
        if hop_prov is None:
            continue
        hop_lead = _confirmed_hop_to_lead(hop)
        if not _is_actionable(hop_lead):
            continue
        cat_upper = _str_or_empty(hop_lead.get("category")).strip().upper()
        val_str = _str_or_empty(hop_lead.get("value")).strip()
        key = (
            cat_upper,
            infra.match_key(cat_upper.lower(), val_str),
            _norm_party(_str_or_empty(hop_lead.get("where_to_request"))),
        )
        pending_by_key.setdefault(key, hop_prov)

    out: list[dict[str, Any]] = []
    emitted_keys: set[tuple[str, str, str]] = set()
    raw_rows = (row for row in report.get("leads") or [] if isinstance(row, dict))
    for raw, lead in zip(raw_rows, leads, strict=True):
        if not _is_actionable(lead):
            continue  # 严格过滤：不可办案化的不套打
        try:
            cat_upper = _str_or_empty(lead.get("category")).strip().upper()
            val_str = _str_or_empty(lead.get("value")).strip()
            norm_val = (
                infra.match_key(cat_upper.lower(), val_str)
                if cat_upper in {"DOMAIN", "IP"} and val_str
                else val_str.casefold()
            )
            dedup_key = (
                cat_upper,
                norm_val,
                _norm_party(_str_or_empty(lead.get("where_to_request"))),
            )
            windows: list[BusinessWindow] = []
            item = reviews.item(raw, windows=windows) if reviews.selected(raw) else None
            letter = _lead_to_letter(
                lead,
                templates,
                attr_index,
                restored_index,
                _verified_subpoena_hop=pending_by_key.get(dedup_key),
                clock_skew_ms=clock_skew_ms,
                business_windows=windows if item and item["claims"]["bidirectional"] else None,
            )
            if item is not None:
                letter["lead_review"] = compact(item)
                claims = item["claims"]
                supported = [label for code, label in (
                    ("consumed", "配置消费"), ("contacted", "归属实连"), ("bidirectional", "双向业务"),
                    ("bridge_registered", "桥接注册"), ("bridge_called", "桥接调用"),
                ) if claims[code]]
                letter["body_md"] += (
                    f"\n## 证据复核 · {item['id'][:12]}\n\n"
                    f"- 已核运行事实：{'、'.join(supported) or '暂无匹配依据'}\n"
                    f"- 运营主体：{'已核实' if claims['operator_verified'] else '仍待核实'}\n"
                )
                if item.get("ambiguous_identity"):
                    letter["body_md"] += "- 实例待核，同一对象缺少可区分的来源，请核对本条受文方及调取事项。\n"
                if claims.get("bidirectional_incomplete"):
                    letter["body_md"] += "- 双向业务复核未完成，运行材料检查已达上限。\n"
            out.append(letter)
            emitted_keys.add(dedup_key)
        except Exception:  # 单条套打异常不应炸掉整体；记录后跳过。
            logger.exception("套打单条文书失败：value=%r", lead.get("value"))

    for hop in pending_hops:
        hop_provenance = _project_subpoena_hop(hop)
        if hop_provenance is None:
            continue
        hop_lead = _confirmed_hop_to_lead(hop)
        if not _is_actionable(hop_lead):
            continue
        cat_upper = _str_or_empty(hop_lead.get("category")).strip().upper()
        val_str = _str_or_empty(hop_lead.get("value")).strip()
        dedup_key = (
            cat_upper,
            infra.match_key(cat_upper.lower(), val_str),
            _norm_party(_str_or_empty(hop_lead.get("where_to_request"))),
        )
        if dedup_key in emitted_keys:
            continue
        try:
            out.append(
                _lead_to_letter(
                    hop_lead,
                    templates,
                    attr_index,
                    restored_index,
                    _verified_subpoena_hop=hop_provenance,
                    clock_skew_ms=clock_skew_ms,
                )
            )
            emitted_keys.add(dedup_key)
        except Exception:  # 单条回执跳次套打异常不应炸掉整体；记录后跳过。
            logger.exception("套打回执下一跳文书失败：return_id=%r", hop.get("return_id"))
    return out


def _safe_filename(value: str, *, fallback: str = "letter") -> str:
    """把标的值清成安全文件名片段（去非法字符、压空白、截断、空则兜底）。"""
    cleaned = _UNSAFE_FILENAME_CHARS.sub("_", value)
    cleaned = re.sub(r"\s+", "_", cleaned).strip("_. ")
    if len(cleaned) > 60:
        cleaned = cleaned[:60].rstrip("_. ")
    return cleaned or fallback


def _draft_filename(category: object, target: str, used: set[str]) -> str:
    """Make one portable filename per draft, including case-only collisions."""
    group = _safe_filename(_str_or_empty(category), fallback="LEAD")
    stem = f"{group}_{_safe_filename(target)}"
    name = stem
    seq = 1
    while name.casefold() in used:
        seq += 1
        name = f"{stem}-{seq}"
    used.add(name.casefold())
    return f"{name}.md"


def write_letters(letters: list[dict[str, Any]], out_dir: str) -> list[str]:
    """把文书写到 <out_dir>/letters/ 下，每份一个 md，再写 index.md 索引。

    文件名：<category>_<value安全名>.md（同名追加序号去重）。编码 UTF-8。
    即使 letters 为空也写一个 index.md（稳定输出）。返回写出的路径列表（含 index.md）。
    """
    base = Path(out_dir) / "letters"
    base.mkdir(parents=True, exist_ok=True)

    written: list[str] = []
    index_lines: list[str] = [
        f"> {DISCLAIMER}",
        "",
        "# 调证 / 协查文书索引",
        "",
        f"共 {len(letters)} 份文书草稿。",
        "",
    ]

    used_names: set[str] = set()
    for letter in letters:
        target = _str_or_empty(letter.get("target"))
        filename = _draft_filename(letter.get("category"), target, used_names)
        file_path = base / filename
        body = _str_or_empty(letter.get("body_md"))
        try:
            file_path.write_text(body, encoding="utf-8")
        except OSError:
            logger.exception("写出文书失败：%s", file_path)
            continue
        written.append(str(file_path))

        recipient = _str_or_empty(letter.get("recipient"))
        index_lines.append(
            f"- [{_md_safe(target)}]({filename}) — 受文机关（候选）：{_md_safe(recipient)}"
        )

    if not letters:
        index_lines.append("（本样本无可套打的调证线索。）")
        index_lines.append(
            "下一步：可先运行 `fxapk digest <report.json>` 复核可见性、待核线索与闭环缺口。"
        )
    index_lines.append("")

    index_path = base / "index.md"
    index_path.write_text("\n".join(index_lines).rstrip() + "\n", encoding="utf-8")
    written.append(str(index_path))
    return written
