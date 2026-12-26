"""iOS 静态样本与描述文件（.ipa / .app / Mach-O / mobileprovision / mobileconfig）分析器。

从 ``ios_loader`` 写入快照的内部结构化摘要（``.fxapk-internal/ios_bundle.json``）提取：
- 企业签（Enterprise In-House）与超级签（AdHoc UDID）线索及 Finding；
- ``.mobileconfig`` WebClip（含锁定/全屏免签封装）、MDM、加密 DNS（DoH/DoT）、VPN 与自定义根证书；
- ``Info.plist`` ATS 放宽、URL Scheme、Associated Domains 与 Mach-O 加密段/可疑注入 dylib。

本地报告保留 100% 原始明文物证与完整 URL（脱敏仅在 ``digest`` / ``fxapk-mcp`` 出口执行）。
"""

from __future__ import annotations

import ipaddress
import json
import logging
import re
from typing import TYPE_CHECKING, Any, cast

from fxapk.core.ios_loader import (
    IOS_BUNDLE_META_KEY,
    SUSPICIOUS_DYLIB_TOKENS as _SUSPICIOUS_DYLIB_TOKENS,
)
from fxapk.core.models import (
    AnalyzerResult,
    Confidence,
    Endpoint,
    Evidence,
    Finding,
    Lead,
    LeadCategory,
    Severity,
)
from fxapk.core.registry import BaseAnalyzer
from fxapk.core.textutil import host_from_url, host_is_private, parse_ipv4

if TYPE_CHECKING:
    from fxapk.core.context import AnalysisContext

logger = logging.getLogger(__name__)

#: 支付 / 社交支付 App 自己的 URL Scheme（第三方应用注册即抢注）。SDK 回调用的 ``wx<AppID>`` /
#: ``ap<AppID>`` 等带应用号的 Scheme 不在内——那是正常接入。
_PAYMENT_APP_SCHEMES: frozenset[str] = frozenset({
    "alipay", "alipays", "alipayshare", "weixin", "wechat", "mqq", "mqqapi", "mqqwallet",
    "uppaywallet", "uppaysdk", "unionpay", "cmbmobilebank", "paypal",
})

_META_KEY = "ios_bundle"
_ASSOC_DOMAIN_PREFIXES: tuple[str, ...] = (
    "applinks:",
    "webcredentials:",
    "activitycontinuation:",
    "managedappdistribution:",
    "appclips:",
)


_MDM_RIGHTS_LABELS: tuple[tuple[int, str], ...] = (
    (0x0001, "查看描述文件"),
    (0x0002, "安装/移除描述文件"),
    (0x0004, "锁屏/清除密码"),
    (0x0008, "远程擦除设备"),
    (0x0010, "查询设备信息"),
    (0x0020, "查询网络信息"),
    (0x0040, "查看预置描述文件"),
    (0x0080, "安装/移除预置描述文件"),
    (0x0100, "查看已装应用列表"),
    (0x0200, "查询访问限制"),
    (0x0400, "查询安全信息"),
    (0x0800, "修改设备设置"),
    (0x1000, "安装/移除应用"),
)


def _describe_mdm_rights(rights: object) -> tuple[list[str], int | None]:
    if not isinstance(rights, int) or isinstance(rights, bool) or rights < 0 or rights > 0x1FFF:
        return [], None
    labels = [label for bit, label in _MDM_RIGHTS_LABELS if rights & bit]
    return labels, rights


def _cms_status(cms_raw: object) -> tuple[bool, str, bool]:
    """Return ``(has_valid_signer_envelope, verification_label, signer_malformed)``."""
    cms_d = cast("dict[str, Any]", cms_raw) if isinstance(cms_raw, dict) else {}
    has_env = bool(cms_d.get("signed"))
    errs = cms_d.get("cms_errors")
    has_errs = isinstance(errs, list) and bool(errs)
    warns = cms_d.get("cms_warnings")
    malformed = isinstance(warns, list) and "cms_signer_info_malformed" in warns
    sc_raw = cms_d.get("signer_count", 0)
    has_signer = (type(sc_raw) is int and sc_raw > 0) or cms_d.get("has_signer_info") is True
    signed = has_env and not has_errs and has_signer
    label = (
        "cms_envelope_unverified"
        if signed
        else ("cms_invalid" if has_errs else ("cms_signerless" if has_env else "unsigned_declared"))
    )
    return signed, label, malformed


def _url_is_private_host(url: str) -> bool:
    from fxapk.analyzers._common import parse_ip_any

    host = host_from_url(url.strip())
    if not host:
        return True
    bare = host.strip("[]").lower()
    if bare in {"localhost", "127.0.0.1", "0.0.0.0", "::1", "::"}:
        return True
    ip_res = parse_ip_any(bare)
    if ip_res is not None:
        return ip_res[1]
    return host_is_private(bare)


def _str(value: object) -> str:
    return value.strip() if isinstance(value, str) else ""


def _grade_profile_url_lead(
    url: str, public_where: str, public_evidence: list[str],
) -> tuple[str, list[str], Confidence, str]:
    from fxapk.core import infra

    if _url_is_private_host(url):
        return "内网/本地地址（非公网可归属主体）", [], Confidence.LOW, infra.ADVICE_SKIP
    host = host_from_url(url.strip())
    bare = host.strip("[]").lower().rstrip(".") if host else ""
    ip_obj = _parse_ip(bare) if bare else None
    if ip_obj is not None:
        advice, reason = infra.classify_ip(str(ip_obj), context=url)
        if advice == infra.ADVICE_SKIP:
            return f"共享地址/已知基础设施 IP（{reason}）", [], Confidence.MEDIUM, infra.ADVICE_SKIP
        if advice == infra.ADVICE_REVIEW:
            return f"待人工复核 IP（{reason}）", [], Confidence.LOW, infra.ADVICE_REVIEW
        return public_where, public_evidence, Confidence.HIGH, infra.ADVICE_INVESTIGATE
    if bare:
        advice, reason = infra.classify_domain(bare)
        if advice == infra.ADVICE_SKIP:
            return f"公共基础设施/已知服务商域名（{reason}）", [], Confidence.MEDIUM, infra.ADVICE_SKIP
        if advice == infra.ADVICE_REVIEW:
            return f"待人工复核域名（{reason}）", [], Confidence.LOW, infra.ADVICE_REVIEW
    return public_where, public_evidence, Confidence.HIGH, infra.ADVICE_INVESTIGATE


def _is_network_url(url: str) -> bool:
    from fxapk.analyzers._common import is_valid_network_url

    return is_valid_network_url(url)


def _is_http_url(url: str, *, https_only: bool = False) -> bool:
    cleaned = url.strip().lower()
    if not _is_network_url(url):
        return False
    return cleaned.startswith("https://") if https_only else cleaned.startswith(("http://", "https://"))


def _parse_ip(raw_host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    ip4 = parse_ipv4(raw_host)
    if ip4 is not None:
        return ip4
    try:
        return ipaddress.ip_address(raw_host)
    except ValueError:
        return None


def _add_url_and_host(
    endpoints: list[Endpoint],
    seen: set[tuple[str, str]],
    url: str,
    ev: Evidence,
) -> None:
    cleaned = url.strip()
    if not cleaned or not _is_network_url(cleaned):
        return
    host = host_from_url(cleaned)
    is_priv = False
    if host:
        from fxapk.analyzers._common import parse_ip_any

        bare = host.strip("[]")
        ip_res = parse_ip_any(bare)
        is_priv = ip_res[1] if ip_res is not None else host_is_private(bare)
    if ("url", cleaned) not in seen:
        seen.add(("url", cleaned))
        endpoints.append(
            Endpoint(
                value=cleaned,
                kind="url",
                is_cleartext=cleaned.lower().startswith(("http://", "ws://")),
                is_private=is_priv,
                evidences=[ev],
            )
        )
    if host:
        _add_host(endpoints, seen, host, ev)


def _add_host(
    endpoints: list[Endpoint],
    seen: set[tuple[str, str]],
    raw_host: str,
    ev: Evidence,
    *,
    ip_only: bool = False,
) -> None:
    from fxapk.analyzers._common import is_valid_domain_hostname, parse_ip_any

    host = raw_host.strip().strip("[]").lower().rstrip(".")
    if not host or "*" in host or host in {"localhost", "127.0.0.1", "0.0.0.0", "::1", "::"}:
        return
    ip_res = parse_ip_any(host)
    if ip_res is not None:
        ip_obj, is_priv = ip_res
        val = str(ip_obj)
        if ("ip", val) in seen:
            return
        seen.add(("ip", val))
        endpoints.append(Endpoint(value=val, kind="ip", is_private=is_priv, evidences=[ev]))
        return
    if ip_only or not is_valid_domain_hostname(host):
        return
    if ("domain", host) in seen:
        return
    seen.add(("domain", host))
    endpoints.append(
        Endpoint(
            value=host,
            kind="domain",
            is_private=host_is_private(host),
            evidences=[ev],
        )
    )


def _extract_associated_domains(entitlements: object) -> list[str]:
    if not isinstance(entitlements, dict):
        return []
    raw_list = cast("dict[str, Any]", entitlements).get("com.apple.developer.associated-domains")
    if not isinstance(raw_list, list):
        return []
    out: list[str] = []
    for item in cast("list[Any]", raw_list):
        if not isinstance(item, str):
            continue
        val = item.strip()
        low = val.lower()
        for prefix in _ASSOC_DOMAIN_PREFIXES:
            if low.startswith(prefix):
                val = val[len(prefix):].strip()
                break
        if "?" in val:
            val = val.split("?", 1)[0].strip()
        if val and val not in out:
            out.append(val)
    return out


class IosBundleAnalyzer(BaseAnalyzer):
    """iOS IPA / .app / Mach-O / mobileprovision / mobileconfig 静态结构与描述文件分析器。"""

    name: str = "ios_bundle"
    requires: list[str] = ["ios"]
    meta_key_categories = {_META_KEY: "record"}
    meta_keys = frozenset(meta_key_categories)

    def analyze(self, ctx: "AnalysisContext") -> AnalyzerResult:
        result = AnalyzerResult(analyzer=self.name)
        raw_bytes = ctx.read_file(IOS_BUNDLE_META_KEY)
        if not raw_bytes:
            return result
        try:
            loaded = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            logger.debug("[%s] 读取内部 iOS 摘要失败 (%s)", self.name, type(exc).__name__)
            return result
        if not isinstance(loaded, dict):
            return result
        raw_bundle = cast("dict[str, Any]", loaded)

        endpoints: list[Endpoint] = []
        seen_ep: set[tuple[str, str]] = set()
        coverage_gaps: list[str] = []
        warnings = [str(w) for w in (raw_bundle.get("warnings") or []) if isinstance(w, str)]

        input_kind = _str(raw_bundle.get("input_kind")) or "ios"
        app_root = _str(raw_bundle.get("app_root"))
        source_member = _str(raw_bundle.get("source_member"))
        bundle_id = _str(raw_bundle.get("bundle_id"))
        app_name = _str(raw_bundle.get("app_name"))
        version_name = _str(raw_bundle.get("version_name"))
        version_code = _str(raw_bundle.get("version_code"))
        min_os = _str(raw_bundle.get("min_os_version"))
        executable = _str(raw_bundle.get("executable"))

        # 1) Mach-O 摘要（架构、FairPlay 加密段、CDHash、可疑注入 dylib）
        macho = raw_bundle.get("macho")
        macho_dict = cast("dict[str, Any]", macho) if isinstance(macho, dict) else {}
        macho_has_errors = isinstance(macho_dict.get("errors"), list) and bool(macho_dict["errors"])
        raw_macho_warns_early = macho_dict.get("warnings")
        enc_info_truncated = isinstance(raw_macho_warns_early, list) and (
            "encryption_info_truncated" in raw_macho_warns_early
            or "load_commands_size_mismatch" in raw_macho_warns_early
        )
        architectures = [str(a) for a in (macho_dict.get("architectures") or []) if isinstance(a, str)]
        is_encrypted: bool | None = (
            bool(macho_dict.get("is_encrypted"))
            if (macho_dict and not macho_dict.get("omitted") and not macho_has_errors and not enc_info_truncated)
            else None
        )
        dylibs = [str(d) for d in (macho_dict.get("dylibs") or []) if isinstance(d, str)]
        raw_dylib_cnt = raw_bundle.get("macho_dylib_count")
        dylib_count = raw_dylib_cnt if type(raw_dylib_cnt) is int and raw_dylib_cnt >= 0 else len(dylibs)
        code_dir = macho_dict.get("code_directory")
        cd_dict = cast("dict[str, Any]", code_dir) if isinstance(code_dir, dict) else {}
        cdhash = _str(cd_dict.get("cdhash"))
        if not min_os:
            min_os = _str(macho_dict.get("min_os_version"))
        macho_loc = _str(raw_bundle.get("main_executable")) or executable or "macho"

        if is_encrypted:
            coverage_gaps.append("encrypted_macho_payload")
            ev = Evidence(
                source="native",
                location=macho_loc,
                snippet=f"cryptid={macho_dict.get('cryptid')} cryptoff={macho_dict.get('cryptoff')} cryptsize={macho_dict.get('cryptsize')}",
            )
            result.findings.append(
                Finding(
                    id="IOS-ENCRYPTED-BINARY",
                    title="iOS 主可执行文件含 FairPlay 加密段",
                    severity=Severity.MEDIUM,
                    category="coverage",
                    description=(
                        f"Mach-O {macho_loc} 的 LC_ENCRYPTION_INFO 显示 cryptid={macho_dict.get('cryptid')}，"
                        "加密区间内的静态字符串与端点已跳过，需在授权测试机砸壳后再复核完整静态面。"
                    ),
                    recommendation="在受控测试设备上获取解密后的 Mach-O 或配合抓包补充分析。",
                    evidences=[ev],
                    confidence=Confidence.HIGH,
                )
            )

        if dylibs:
            suspicious_dylibs = [
                lib for lib in dylibs if any(tok in lib.lower() for tok in _SUSPICIOUS_DYLIB_TOKENS)
            ]
        else:
            raw_susp = raw_bundle.get("macho_suspicious_dylibs")
            suspicious_dylibs = (
                [
                    str(lib) for lib in cast("list[Any]", raw_susp)
                    if isinstance(lib, str) and any(tok in lib.lower() for tok in _SUSPICIOUS_DYLIB_TOKENS)
                ]
                if isinstance(raw_susp, list)
                else []
            )
        if suspicious_dylibs:
            ev = Evidence(
                source="native",
                location=macho_loc,
                snippet=", ".join(suspicious_dylibs[:8]),
            )
            result.findings.append(
                Finding(
                    id="IOS-DYLIB-INJECTION",
                    title="检测到可疑注入 / Hook 动态库依赖",
                    severity=Severity.HIGH,
                    category="tampering",
                    description=(
                        f"Mach-O 链接了非常规注入/Hook 动态库：{', '.join(suspicious_dylibs[:8])}，"
                        "常见于二次重打包、免越狱注入或反检测改包。"
                    ),
                    recommendation="核实该 IPA 分发来源及动态库功能，确认是否属于被篡改重打包样本。",
                    evidences=[ev],
                    confidence=Confidence.HIGH,
                )
            )

        # 2) embedded.mobileprovision（企业签 / 超级签 / 开发签）
        mp = raw_bundle.get("mobileprovision")
        mp_dict = cast("dict[str, Any]", mp) if isinstance(mp, dict) else {}
        mp_has_error = bool(mp_dict.get("error"))
        if mp_dict and not mp_has_error:
            mp_cms = raw_bundle.get("mobileprovision_cms")
            provision_signed_val, provision_verification, mp_malformed = _cms_status(mp_cms)
            provision_signed: bool | None = provision_signed_val
            if mp_malformed:
                coverage_gaps.append("mobileprovision_cms_signer_malformed")
            if isinstance(mp_cms, dict) and "cms_signer_cert_ambiguous" in (mp_cms.get("cms_warnings") or ()):
                coverage_gaps.append("mobileprovision_cms_signer_cert_ambiguous")
        else:
            provision_signed = None
            provision_verification = ""
        standalone_cms = raw_bundle.get("cms") if isinstance(raw_bundle.get("mobileconfig"), dict) else None
        if isinstance(standalone_cms, dict):
            prof_signed_val, profile_verification, _pm = _cms_status(standalone_cms)
            profile_signed: bool | None = prof_signed_val
            if "cms_signer_cert_ambiguous" in (standalone_cms.get("cms_warnings") or ()):
                coverage_gaps.append("profile_cms_signer_cert_ambiguous")
        else:
            profile_signed = None
            profile_verification = ""
        provision_type = _str(mp_dict.get("provision_type"))
        raw_teams = mp_dict.get("TeamIdentifier")
        profile_team_id = ""
        if isinstance(raw_teams, list) and raw_teams:
            profile_team_id = _str(cast("list[Any]", raw_teams)[0])
        elif isinstance(raw_teams, str):
            profile_team_id = raw_teams.strip()
        exec_team_id = _str(cd_dict.get("team_id"))
        team_id = profile_team_id or exec_team_id
        team_name = _str(mp_dict.get("TeamName"))
        mp_uuid = _str(mp_dict.get("UUID"))
        app_id_name = _str(mp_dict.get("AppIDName"))
        exp_date = _str(mp_dict.get("ExpirationDate"))
        dev_count_raw = mp_dict.get("provisioned_device_count", 0)
        dev_count = dev_count_raw if isinstance(dev_count_raw, int) and not isinstance(dev_count_raw, bool) else 0
        mp_loc = (
            f"{app_root}embedded.mobileprovision"
            if app_root
            else ("embedded.mobileprovision" if input_kind in {"ios_ipa", "ios_dir"} else (source_member or "profile.mobileprovision"))
        )
        dev_cert_shas = [
            _str(cast("dict[str, Any]", c).get("sha256"))
            for c in (mp_dict.get("DeveloperCertificates") or [])
            if isinstance(c, dict) and _str(cast("dict[str, Any]", c).get("sha256"))
        ]
        if mp_dict and not mp_has_error and not provision_signed:
            coverage_gaps.append(f"mobileprovision_{provision_verification}")

        if provision_type == "enterprise":
            mp_ev = Evidence(
                source="cert",
                location=mp_loc,
                snippet=(
                    f"ProvisionsAllDevices=true verification={provision_verification} "
                    f"TeamIdentifier={profile_team_id} TeamName={team_name} UUID={mp_uuid}"
                ),
            )
            sig_note = (
                "（含 CMS 封装，离线未做密码学验签）"
                if provision_signed
                else f"（未签名或 CMS 封装异常：{provision_verification}，仅作声明候选）"
            )
            result.findings.append(
                Finding(
                    id="IOS-ENTERPRISE-PROVISION",
                    title="iOS 企业级签名（Enterprise In-House）分发特征",
                    severity=Severity.HIGH if provision_signed else Severity.MEDIUM,
                    category="signing",
                    description=(
                        f"描述文件声明了 ProvisionsAllDevices=true{sig_note}："
                        f"TeamIdentifier={profile_team_id or '未知'}，TeamName={team_name or '未知'}，"
                        f"UUID={mp_uuid or '未知'}，过期时间={exp_date or '未知'}。"
                        "iOS 侧载常通过购买或滥用企业签名绕过 App Store 审核。"
                    ),
                    recommendation="围绕 TeamIdentifier、企业主体及证书 SHA-256 排查证书来源、签发平台与同签样本。",
                    evidences=[mp_ev],
                    confidence=Confidence.MEDIUM if provision_signed else Confidence.LOW,
                )
            )
            lead_val = (
                f"apple-enterprise-team:{profile_team_id}"
                if profile_team_id
                else f"apple-enterprise:{mp_uuid or bundle_id}"
            )
            result.leads.append(
                Lead(
                    category=LeadCategory.SIGNING,
                    value=lead_val,
                    subject=team_name or None,
                    where_to_request="Apple Inc.（Apple Developer Enterprise Program 法务协查通道）/ 涉案签名分发商",
                    evidence_to_obtain=[
                        f"TeamIdentifier={profile_team_id or '未知'} 对应的企业开发者注册实名信息、D-U-N-S 编号、联系人及付款记录",
                        "涉案时间窗内企业证书签发、吊销记录及关联 AppID / Bundle ID 清单",
                    ],
                    confidence=Confidence.MEDIUM if provision_signed else Confidence.LOW,
                    source_refs=[mp_ev],
                    notes=(
                        f"verification={provision_verification} AppIDName={app_id_name} "
                        f"UUID={mp_uuid} Expiration={exp_date} dev_certs={','.join(dev_cert_shas[:4])}"
                    ),
                    advice="建议调证" if provision_signed else "待核",
                )
            )
        elif provision_type == "adhoc":
            mp_ev = Evidence(
                source="cert",
                location=mp_loc,
                snippet=(
                    f"AdHoc verification={provision_verification} TeamIdentifier={profile_team_id} "
                    f"TeamName={team_name} ProvisionedDevices={dev_count} UUID={mp_uuid}"
                ),
            )
            result.findings.append(
                Finding(
                    id="IOS-ADHOC-SUPERSIGN",
                    title=f"iOS AdHoc 超级签 / 定向设备签名（已登记 {dev_count} 台 UDID）",
                    severity=Severity.MEDIUM if provision_signed else Severity.LOW,
                    category="signing",
                    description=(
                        f"描述文件声明为 AdHoc 模式（verification={provision_verification}）且登记了 {dev_count} 台设备 UDID："
                        f"TeamIdentifier={profile_team_id or '未知'}，TeamName={team_name or '未知'}，UUID={mp_uuid or '未知'}。"
                        "常见于个人开发者账号池“超级签”绕过 App Store 分发或内部测试包。"
                    ),
                    recommendation="核对 TeamIdentifier 及开发者证书指纹，排查是否属于批量超级签账号池。",
                    evidences=[mp_ev],
                    confidence=Confidence.MEDIUM if provision_signed else Confidence.LOW,
                )
            )
            if profile_team_id or mp_uuid:
                result.leads.append(
                    Lead(
                        category=LeadCategory.SIGNING,
                        value=f"apple-adhoc-team:{profile_team_id}" if profile_team_id else f"apple-adhoc:{mp_uuid}",
                        subject=team_name or None,
                        where_to_request="Apple Inc.（Apple Developer 法务协查通道）/ 超级签分发服务商",
                        evidence_to_obtain=[
                            f"TeamIdentifier={profile_team_id or '未知'} 对应的开发者账号注册实名信息、绑卡支付记录与登录 IP",
                            "ProvisionedDevices UDID 注册时间及同账号签发描述文件列表",
                        ],
                        confidence=Confidence.MEDIUM if provision_signed else Confidence.LOW,
                        source_refs=[mp_ev],
                        notes=(
                            f"verification={provision_verification} ProvisionedDevices={dev_count} "
                            f"UUID={mp_uuid} Expiration={exp_date}"
                        ),
                        advice="建议调证" if provision_signed else "待核",
                    )
                )

        # 3) .mobileconfig（独立描述文件 + IPA/目录内嵌描述文件）
        all_profiles: list[tuple[str, dict[str, Any], dict[str, Any] | None]] = []
        standalone_mc = raw_bundle.get("mobileconfig")
        if isinstance(standalone_mc, dict):
            s_rec: dict[str, Any] | None = None
            if isinstance(standalone_cms, dict):
                s_rec = {
                    "signed": profile_signed,
                    "verification": profile_verification,
                    "cms": standalone_cms,
                }
            all_profiles.append((source_member or bundle_id or "profile.mobileconfig", cast("dict[str, Any]", standalone_mc), s_rec))
        raw_embedded = raw_bundle.get("mobileconfigs")
        if isinstance(raw_embedded, list):
            for item in cast("list[Any]", raw_embedded):
                if isinstance(item, dict):
                    item_d = cast("dict[str, Any]", item)
                    if item_d.get("error"):
                        coverage_gaps.append("mobileconfig_parse_failed")
                    mc_obj = item_d.get("mobileconfig")
                    if isinstance(mc_obj, dict):
                        emb_cms = item_d.get("cms")
                        emb_rec: dict[str, Any] | None = None
                        if isinstance(emb_cms, dict):
                            emb_cms_d = cast("dict[str, Any]", emb_cms)
                            emb_signed, emb_ver, emb_mal = _cms_status(emb_cms_d)
                            if "cms_signer_cert_ambiguous" in (emb_cms_d.get("cms_warnings") or ()):
                                coverage_gaps.append("embedded_mobileconfig_cms_signer_cert_ambiguous")
                            emb_rec = {
                                "signed": emb_signed,
                                "verification": emb_ver,
                                "malformed": emb_mal,
                                "cms": emb_cms_d,
                            }
                        all_profiles.append((_str(item_d.get("member")) or "embedded.mobileconfig", cast("dict[str, Any]", mc_obj), emb_rec))

        webclip_count = mdm_count = custom_ca_count = encrypted_dns_count = 0
        for prof_loc, prof, _prof_cms in all_profiles:
            if prof.get("payloads_truncated") is True:
                coverage_gaps.append("mobileconfig_payloads_truncated")
            if prof.get("has_encrypted_payload_content") is True:
                coverage_gaps.append("mobileconfig_encrypted_payload_content")
            removal_disallowed = prof.get("PayloadRemovalDisallowed") is True
            payloads = prof.get("payloads")
            if not isinstance(payloads, list):
                continue
            for p_idx, p_item in enumerate(cast("list[Any]", payloads)):
                if not isinstance(p_item, dict):
                    continue
                payload = cast("dict[str, Any]", p_item)
                ptype = _str(payload.get("PayloadType"))
                ptype_low = ptype.lower()
                ploc = f"{prof_loc}#payload[{p_idx}]"
                if ptype_low == "com.apple.webclip.managed":
                    webclip_count += 1
                    url = _str(payload.get("URL"))
                    label = _str(payload.get("Label"))
                    full_screen = payload.get("FullScreen") is True
                    is_removable = payload.get("IsRemovable")
                    webclip_locked = is_removable is False
                    ev = Evidence(
                        source="resource",
                        location=ploc,
                        snippet=(
                            f"WebClip label={label!r} URL={url} FullScreen={full_screen} "
                            f"is_removable={is_removable} webclip_locked={webclip_locked} "
                            f"profile_removal_disallowed={removal_disallowed}"
                        ),
                    )
                    if url and _is_http_url(url):
                        _add_url_and_host(endpoints, seen_ep, url, ev)
                        wc_where, wc_ev, wc_conf, wc_adv = _grade_profile_url_lead(
                            url,
                            "目标 WebClip 落地页域名注册商 / 托管商 / CDN 服务商",
                            [
                                "落地页域名注册实名信息、解析变更记录与源站服务器归属",
                                "涉案时间窗内 Web 访问日志及后台运维登录 IP",
                            ],
                        )
                        result.leads.append(
                            Lead(
                                category=LeadCategory.CHANNEL,
                                value=url,
                                where_to_request=wc_where,
                                evidence_to_obtain=wc_ev,
                                confidence=wc_conf,
                                source_refs=[ev],
                                notes=(
                                    f"WebClip label={label} FullScreen={full_screen} "
                                    f"webclip_locked={webclip_locked} profile_removal_disallowed={removal_disallowed}"
                                ),
                                advice=wc_adv,
                            )
                        )
                    fid = "IOS-MOBILECONFIG-LOCKED-WEBCLIP" if (webclip_locked or full_screen) else "IOS-MOBILECONFIG-WEBCLIP"
                    prof_lock_note = "；外层描述文件声明 PayloadRemovalDisallowed=true" if removal_disallowed else ""
                    result.findings.append(
                        Finding(
                            id=fid,
                            title="iOS 描述文件含 WebClip 网页封装" + ("（全屏/禁止移除）" if (webclip_locked or full_screen) else ""),
                            severity=Severity.HIGH if webclip_locked else Severity.MEDIUM,
                            category="distribution",
                            description=(
                                f"描述文件 {prof_loc} 声明桌面 WebClip（标签={label or '无'}，目标={url or '空'}，"
                                f"全屏={full_screen}，WebClip 禁止移除={webclip_locked}{prof_lock_note}），"
                                "常见于 iOS 免签 H5 网页封装。"
                            ),
                            recommendation="对目标 URL 与落地主机开展溯源调证，并核查描述文件签名证书。",
                            evidences=[ev],
                            confidence=Confidence.HIGH,
                        )
                    )
                elif ptype_low == "profile service":
                    url = _str(payload.get("URL"))
                    attrs_raw = payload.get("DeviceAttributes")
                    attrs = [str(a) for a in cast("list[Any]", attrs_raw) if isinstance(a, str)] if isinstance(attrs_raw, list) else []
                    requests_udid = any(a.strip().upper() == "UDID" for a in attrs)
                    ev = Evidence(
                        source="resource",
                        location=ploc,
                        snippet=f"Profile Service URL={url} attrs={','.join(attrs[:8])}",
                    )
                    if url and _is_http_url(url):
                        _add_url_and_host(endpoints, seen_ep, url, ev)
                        ota_ev_items = [
                            "OTA 回调域名注册实名信息、服务器归属及 UDID 采集访问日志"
                            if requests_udid
                            else "OTA 回调域名注册实名信息、服务器归属及设备注册回调访问日志",
                        ]
                        ota_where, ota_ev, ota_conf, ota_adv = _grade_profile_url_lead(
                            url,
                            "OTA 描述文件回调域名注册商 / 托管商 / CDN 服务商",
                            ota_ev_items,
                        )
                        result.leads.append(
                            Lead(
                                category=LeadCategory.CHANNEL,
                                value=url,
                                where_to_request=ota_where,
                                evidence_to_obtain=ota_ev,
                                confidence=ota_conf,
                                source_refs=[ev],
                                notes=f"OTA DeviceAttributes={','.join(attrs[:16])}",
                                advice=ota_adv,
                            )
                        )
                    result.findings.append(
                        Finding(
                            id="IOS-MOBILECONFIG-OTA-ENROLL",
                            title=(
                                "iOS OTA 描述文件（Profile Service / UDID 采集）"
                                if requests_udid
                                else "iOS OTA 描述文件（Profile Service 设备注册）"
                            ),
                            severity=Severity.MEDIUM,
                            category="distribution",
                            description=(
                                f"描述文件 {prof_loc} 为 Profile Service OTA 注册载荷（URL={url or '空'}，采集字段={', '.join(attrs[:8])}），明确请求采集设备 UDID，常用于超级签名/设备绑定并下发后续签名包。"
                                if requests_udid
                                else f"描述文件 {prof_loc} 为 Profile Service OTA 注册载荷（URL={url or '空'}，声明采集字段={', '.join(attrs[:8]) or '无'}，未声明 UDID），用于设备属性回传与后续配置下发。"
                            ),
                            recommendation="核查回调服务器归属及后续下发链。",
                            evidences=[ev],
                            confidence=Confidence.HIGH,
                        )
                    )
                elif ptype_low == "com.apple.mdm":
                    mdm_count += 1
                    server_url = _str(payload.get("ServerURL"))
                    checkin_url = _str(payload.get("CheckInURL"))
                    topic = _str(payload.get("Topic"))
                    rights = payload.get("AccessRights")
                    ev = Evidence(
                        source="resource",
                        location=ploc,
                        snippet=f"MDM ServerURL={server_url} CheckInURL={checkin_url} Topic={topic} AccessRights={rights}",
                    )
                    for target_url in (server_url, checkin_url):
                        if target_url and _is_http_url(target_url, https_only=True):
                            _add_url_and_host(endpoints, seen_ep, target_url, ev)
                            mdm_where, mdm_ev, mdm_conf, mdm_adv = _grade_profile_url_lead(
                                target_url,
                                "MDM 控制端域名注册商 / 托管商 / Apple APNs MDM Topic 协查",
                                [
                                    "MDM ServerURL/CheckInURL 对应服务器租用实名信息及下发指令日志",
                                    f"APNs Topic={topic or '未知'} 关联的 MDM 推送证书申请主体",
                                ],
                            )
                            result.leads.append(
                                Lead(
                                    category=LeadCategory.ADMIN_PANEL,
                                    value=target_url,
                                    where_to_request=mdm_where,
                                    evidence_to_obtain=mdm_ev,
                                    confidence=mdm_conf,
                                    source_refs=[ev],
                                    notes=f"MDM Topic={topic} AccessRights={rights}",
                                    advice=mdm_adv,
                                )
                            )
                    right_labels, right_mask = _describe_mdm_rights(rights)
                    valid_server_url = bool(server_url and _is_http_url(server_url, https_only=True))
                    complete_enroll = bool(valid_server_url and topic)
                    if not valid_server_url:
                        mdm_severity = Severity.MEDIUM
                    elif right_mask is not None:
                        if (right_mask & (0x0004 | 0x0008 | 0x1000)) and complete_enroll:
                            mdm_severity = Severity.CRITICAL
                        elif right_mask & (0x0002 | 0x0004 | 0x0008 | 0x0080 | 0x0800 | 0x1000):
                            mdm_severity = Severity.HIGH
                        else:
                            mdm_severity = Severity.MEDIUM
                    else:
                        mdm_severity = Severity.HIGH if complete_enroll else Severity.MEDIUM
                    cap_text = (
                        "声明权限：" + "、".join(right_labels)
                        if right_labels
                        else ("声明权限位为 0（未声明控制项）" if right_mask == 0 else "未声明有效 AccessRights 位掩码")
                    )
                    incomplete_note = "" if complete_enroll else "（ServerURL 无效/缺失或 Topic 字段不完整）"
                    result.findings.append(
                        Finding(
                            id="IOS-MOBILECONFIG-MDM-ENROLL",
                            title="iOS 描述文件声明 MDM 远程设备管理注册载荷",
                            severity=mdm_severity,
                            category="device_control",
                            description=(
                                f"描述文件 {prof_loc} 静态声明 MDM 注册载荷{incomplete_note}"
                                f"（ServerURL={server_url or '空'}，CheckInURL={checkin_url or '空'}，"
                                f"AccessRights={rights}；{cap_text}）。"
                                "该发现仅表示文件内存在注册声明，不等同于设备已成功注册或已发生恶意控制。"
                            ),
                            recommendation="重点核查 MDM 控制端服务器、APNs Topic 证书主体、分发渠道及是否实际完成注册。",
                            evidences=[ev],
                            confidence=(
                                Confidence.HIGH
                                if complete_enroll
                                else (Confidence.MEDIUM if valid_server_url else Confidence.LOW)
                            ),
                        )
                    )
                elif ptype == "com.apple.dnsSettings.managed":
                    from fxapk.analyzers._common import is_valid_domain_hostname, parse_ip_any

                    dns_obj = payload.get("DNSSettings")
                    dns_dict = cast("dict[str, Any]", dns_obj) if isinstance(dns_obj, dict) else {}
                    dns_url = _str(dns_dict.get("ServerURL"))
                    dns_proto = _str(dns_dict.get("DNSProtocol"))
                    dns_proto_low = dns_proto.lower()
                    dns_name = _str(dns_dict.get("ServerName"))
                    addrs = dns_dict.get("ServerAddresses")
                    addr_list = [str(a).strip() for a in cast("list[Any]", addrs) if isinstance(a, str) and a.strip()] if isinstance(addrs, list) else []
                    valid_dns_url = bool(dns_url and _is_http_url(dns_url, https_only=True))
                    valid_dns_name = bool(dns_name and is_valid_domain_hostname(dns_name))
                    valid_addrs = [a for a in addr_list[:16] if parse_ip_any(a) is not None]
                    ev = Evidence(
                        source="resource",
                        location=ploc,
                        snippet=f"DNSSettings proto={dns_proto} ServerURL={dns_url} ServerName={dns_name} addrs={','.join(valid_addrs[:4])}",
                    )
                    if dns_proto_low == "https":
                        if valid_dns_url:
                            _add_url_and_host(endpoints, seen_ep, dns_url, ev)
                        for addr in valid_addrs:
                            _add_host(endpoints, seen_ep, addr, ev, ip_only=True)
                    elif dns_proto_low == "tls":
                        if valid_dns_name:
                            _add_host(endpoints, seen_ep, dns_name, ev)
                        for addr in valid_addrs:
                            _add_host(endpoints, seen_ep, addr, ev, ip_only=True)
                    else:
                        if valid_dns_url:
                            _add_url_and_host(endpoints, seen_ep, dns_url, ev)
                        if valid_dns_name:
                            _add_host(endpoints, seen_ep, dns_name, ev)
                        for addr in valid_addrs:
                            _add_host(endpoints, seen_ep, addr, ev, ip_only=True)
                    has_valid_dns = (
                        (dns_proto_low == "https" and valid_dns_url)
                        or (dns_proto_low == "tls" and (valid_dns_name or bool(valid_addrs)))
                    )
                    if has_valid_dns:
                        encrypted_dns_count += 1
                        conflict_note = ""
                        if dns_proto_low == "https":
                            target_desc = dns_url
                            if dns_name:
                                conflict_note = f"（另含未按 HTTPS 协议启用的原始声明 ServerName={dns_name}）"
                        else:
                            target_desc = dns_name if valid_dns_name else ",".join(valid_addrs)
                            if dns_url:
                                conflict_note = f"（另含未按 TLS 协议启用的原始声明 ServerURL={dns_url}）"
                        result.findings.append(
                            Finding(
                                id="IOS-MOBILECONFIG-ENCRYPTED-DNS",
                                title="iOS 描述文件静态声明自定义加密 DNS（DoH/DoT）",
                                severity=Severity.MEDIUM,
                                category="network",
                                description=(
                                    f"描述文件 {prof_loc} 静态声明自定义加密 DNS 配置（协议={dns_proto}，"
                                    f"目标={target_desc}）{conflict_note}，安装生效后可重定向设备 DNS 解析，需核查是否用于绕过封堵或引导 C2。"
                                ),
                                recommendation="核查 DNS 服务器归属及解析日志，排查是否用于反封堵或域名劫持。",
                                evidences=[ev],
                                confidence=Confidence.HIGH,
                            )
                        )
                elif ptype_low in {"com.apple.vpn.managed", "com.apple.vpn.managed.applayer"}:
                    remotes: list[str] = []
                    top_remote = _str(payload.get("RemoteAddress"))
                    if top_remote:
                        remotes.append(top_remote)
                    for sub_key in ("VPN", "IKEv2", "IPSec"):
                        sub = payload.get(sub_key)
                        if isinstance(sub, dict):
                            ra = _str(cast("dict[str, Any]", sub).get("RemoteAddress"))
                            if ra:
                                remotes.append(ra)
                    ppp = payload.get("PPP")
                    if isinstance(ppp, dict):
                        cra = _str(cast("dict[str, Any]", ppp).get("CommRemoteAddress"))
                        if cra:
                            remotes.append(cra)
                    ev = Evidence(
                        source="resource",
                        location=ploc,
                        snippet=f"VPN type={_str(payload.get('VPNType'))} remotes={','.join(remotes[:4])}",
                    )
                    for remote in remotes:
                        _add_host(endpoints, seen_ep, remote, ev)
                    result.findings.append(
                        Finding(
                            id="IOS-MOBILECONFIG-VPN",
                            title="iOS 描述文件配置 VPN 隧道载荷",
                            severity=Severity.MEDIUM,
                            category="network",
                            description=f"描述文件 {prof_loc} 包含 VPN 配置（远端地址={', '.join(remotes) or '未知'}），可能用于流量代理或劫持。",
                            recommendation="核查 VPN 远端服务器归属与连接目的。",
                            evidences=[ev],
                            confidence=Confidence.HIGH,
                        )
                    )
                elif ptype in {
                    "com.apple.security.root",
                    "com.apple.security.pkcs1",
                    "com.apple.security.pem",
                }:
                    cert_file = _str(payload.get("PayloadCertificateFileName"))
                    emb = payload.get("embedded_cert")
                    emb_dict = cast("dict[str, Any]", emb) if isinstance(emb, dict) else {}
                    emb_subj = _str(emb_dict.get("subject"))
                    emb_sha = _str(emb_dict.get("sha256"))
                    has_parsed_cert = bool(emb_sha)
                    cert_is_ca = emb_dict.get("is_ca")
                    is_self_issued = emb_dict.get("is_self_issued")
                    is_ca_payload = has_parsed_cert and (
                        (ptype == "com.apple.security.root" and cert_is_ca is not False and is_self_issued is not False)
                        or (cert_is_ca is True and is_self_issued is True)
                    )
                    is_intermediate_ca = has_parsed_cert and cert_is_ca is True and is_self_issued is False
                    ev = Evidence(
                        source="cert",
                        location=ploc,
                        snippet=f"type={ptype} file={cert_file} subject={emb_subj} sha256={emb_sha}",
                    )
                    if is_ca_payload:
                        custom_ca_count += 1
                        result.findings.append(
                            Finding(
                                id="IOS-MOBILECONFIG-CUSTOM-CA",
                                title="iOS 描述文件植入自定义根 CA 证书",
                                severity=Severity.HIGH,
                                category="crypto",
                                description=f"描述文件 {prof_loc} 携带根 CA 证书载荷（{ptype}，文件名={cert_file or '无'}，主体={emb_subj or '未知'}，SHA-256={emb_sha}），若被信任可用于中间人解密 HTTPS 流量。",
                                recommendation="核查植入证书签发者与用途，排查是否存在流量劫持。",
                                evidences=[ev],
                                confidence=Confidence.HIGH,
                            )
                        )
                    elif is_intermediate_ca:
                        result.findings.append(
                            Finding(
                                id="IOS-MOBILECONFIG-INTERMEDIATE-CA",
                                title="iOS 描述文件植入中间 CA 证书",
                                severity=Severity.MEDIUM,
                                category="crypto",
                                description=f"描述文件 {prof_loc} 携带非自签发中间 CA 证书载荷（{ptype}，BasicConstraints cA=TRUE 且 issuer != subject，文件名={cert_file or '无'}，主体={emb_subj or '未知'}，SHA-256={emb_sha}），未计入自定义根 CA 计数。",
                                recommendation="核查该中间 CA 证书链上游签发者及植入用途，确认是否配合自定义根证书使用。",
                                evidences=[ev],
                                confidence=Confidence.HIGH,
                            )
                        )
                    elif ptype == "com.apple.security.root" and not has_parsed_cert:
                        result.findings.append(
                            Finding(
                                id="IOS-MOBILECONFIG-ROOT-CA-DECLARED",
                                title="iOS 描述文件声明根证书载荷（未解析出有效证书实体）",
                                severity=Severity.LOW,
                                category="crypto",
                                description=f"描述文件 {prof_loc} 声明了 {ptype}（文件名={cert_file or '无'}），但缺少或未能解析出有效 DER 证书内容，未计入已观测根 CA。",
                                recommendation="复核原始描述文件是否包含有效证书载荷或已截断。",
                                evidences=[ev],
                                confidence=Confidence.LOW,
                            )
                        )
                    else:
                        result.findings.append(
                            Finding(
                                id="IOS-MOBILECONFIG-EMBEDDED-CERT",
                                title="iOS 描述文件携带非根证书载荷",
                                severity=Severity.LOW,
                                category="crypto",
                                description=f"描述文件 {prof_loc} 携带通用证书容器（{ptype}，文件名={cert_file or '无'}，主体={emb_subj or '未知'}，SHA-256={emb_sha or '未知'}），未确认为根 CA 证书。",
                                recommendation="按需核对证书用途（客户端/叶证书或中间证书）。",
                                evidences=[ev],
                                confidence=Confidence.MEDIUM,
                            )
                        )

        # 4) Info.plist ATS / URL Schemes / Associated Domains
        info_plist = raw_bundle.get("info_plist")
        info_dict = cast("dict[str, Any]", info_plist) if isinstance(info_plist, dict) else {}
        info_loc = f"{app_root}Info.plist" if app_root else "Info.plist"
        ats = info_dict.get("NSAppTransportSecurity")
        ats_dict = cast("dict[str, Any]", ats) if isinstance(ats, dict) else {}
        ats_arbitrary = ats_dict.get("NSAllowsArbitraryLoads") is True
        scoped_ats_keys = [
            k for k in (
                "NSAllowsArbitraryLoadsInWebContent",
                "NSAllowsArbitraryLoadsForMedia",
                "NSAllowsLocalNetworking",
            )
            if k in ats_dict
        ]
        if ats_arbitrary:
            if scoped_ats_keys:
                ats_title = "iOS Info.plist 声明 NSAllowsArbitraryLoads（iOS 10+ 被局部例外键覆写）"
                ats_desc = (
                    "NSAppTransportSecurity 同时声明了 NSAllowsArbitraryLoads=true 与局部例外键 "
                    f"({', '.join(scoped_ats_keys)})；在 iOS 10 及以上系统全局键会被忽略，仅作旧系统兼容声明。"
                )
                ats_conf = Confidence.MEDIUM
            else:
                ats_title = "iOS Info.plist 全局放宽 ATS 明文传输限制"
                ats_desc = "NSAppTransportSecurity.NSAllowsArbitraryLoads=true 允许应用发起明文 HTTP 或弱 TLS 连接。"
                ats_conf = Confidence.HIGH
            result.findings.append(
                Finding(
                    id="IOS-ATS-ARBITRARY-LOADS",
                    title=ats_title,
                    severity=Severity.LOW,
                    category="network",
                    description=ats_desc,
                    recommendation="结合网络端点列表核查明文业务接口。",
                    evidences=[Evidence(source="manifest", location=info_loc, snippet="NSAllowsArbitraryLoads=true")],
                    confidence=ats_conf,
                )
            )
        exc_domains = ats_dict.get("NSExceptionDomains")
        if isinstance(exc_domains, dict):
            for dom in cast("dict[str, Any]", exc_domains):
                if isinstance(dom, str) and dom.strip():
                    _add_host(
                        endpoints,
                        seen_ep,
                        dom,
                        Evidence(source="manifest", location=f"{info_loc}#NSExceptionDomains", snippet=dom.strip()),
                    )

        url_schemes: list[str] = []
        raw_url_types = info_dict.get("CFBundleURLTypes")
        if isinstance(raw_url_types, list):
            for ut in cast("list[Any]", raw_url_types):
                if isinstance(ut, dict):
                    schemes = cast("dict[str, Any]", ut).get("CFBundleURLSchemes")
                    if isinstance(schemes, list):
                        for sc in cast("list[Any]", schemes):
                            if isinstance(sc, str) and sc.strip() and sc.strip() not in url_schemes:
                                url_schemes.append(sc.strip())

        hijacked = sorted({sc for sc in url_schemes if sc.lower() in _PAYMENT_APP_SCHEMES})
        if hijacked:
            result.findings.append(
                Finding(
                    id="IOS-PAYMENT-SCHEME-HIJACK",
                    title="iOS 应用注册了支付类 App 的 URL Scheme",
                    severity=Severity.HIGH,
                    category="behavior",
                    description=(
                        f"Info.plist 的 CFBundleURLSchemes 注册了 {', '.join(hijacked)}。这些 Scheme 属于支付 / 社交支付 App，"
                        "第三方应用注册它们可截获本应回到正版 App 的支付回调或拉起请求。"
                    ),
                    recommendation="核对样本是否仿冒支付 App 或截获支付回调；结合签名与 Bundle ID 判断是否为正版应用。",
                    evidences=[Evidence(source="manifest", location=f"{info_loc}#CFBundleURLTypes",
                                        snippet=", ".join(hijacked))],
                    confidence=Confidence.MEDIUM,
                )
            )

        assoc_domains: list[str] = []
        for dom in _extract_associated_domains(macho_dict.get("entitlements")):
            if dom not in assoc_domains:
                assoc_domains.append(dom)
                if "*" not in dom:
                    _add_host(
                        endpoints,
                        seen_ep,
                        dom,
                        Evidence(
                            source="manifest",
                            location=f"{macho_loc}#entitlements:associated-domains",
                            snippet=dom,
                        ),
                    )
        profile_assoc_domains: list[str] = []
        for dom in _extract_associated_domains(mp_dict.get("Entitlements")):
            if dom not in profile_assoc_domains:
                profile_assoc_domains.append(dom)

        ent_keys_set: set[str] = set()
        for ent_src in (macho_dict.get("entitlements"), mp_dict.get("Entitlements")):
            if isinstance(ent_src, dict):
                ent_keys_set.update(str(k) for k in cast("dict[str, Any]", ent_src))

        hermes_members = raw_bundle.get("hermes_members")
        hermes_count = len(hermes_members) if isinstance(hermes_members, list) else 0
        flutter_detected = bool(
            raw_bundle.get("flutter_app_member") and raw_bundle.get("flutter_engine_member")
        )

        omitted_keys = raw_bundle.get("omitted_keys")
        if isinstance(omitted_keys, list):
            for ok_key in cast("list[Any]", omitted_keys):
                if isinstance(ok_key, str) and ok_key:
                    coverage_gaps.append(f"bundle_omitted:{ok_key}")
        if raw_bundle.get("omitted"):
            coverage_gaps.append("bundle_json_cap")
        if isinstance(macho_dict.get("errors"), list) and macho_dict["errors"]:
            coverage_gaps.append("macho_parse_incomplete")
            warnings.extend(f"macho:{e}" for e in cast("list[Any]", macho_dict["errors"]) if isinstance(e, str))
        raw_macho_warns = macho_dict.get("warnings")
        if isinstance(raw_macho_warns, list) and raw_macho_warns:
            macho_warn_strs = [w for w in cast("list[Any]", raw_macho_warns) if isinstance(w, str)]
            macho_warn_set = set(macho_warn_strs)
            if "string_budget_reached" in macho_warn_set:
                coverage_gaps.append("macho_string_budget_reached")
            if any(
                w == "section_scan_budget_reached" or w.startswith("section_scan_budget_reached:")
                for w in macho_warn_strs
            ):
                coverage_gaps.append("macho_section_scan_budget_reached")
            if "macho_cms:cms_signer_cert_ambiguous" in macho_warn_set or "cms_signer_cert_ambiguous" in macho_warn_set:
                coverage_gaps.append("macho_cms_signer_cert_ambiguous")
            if any(w.startswith("strings_skipped:overlong") for w in macho_warn_strs):
                coverage_gaps.append("macho_overlong_strings_skipped")
            if any(w.startswith("strings_skipped:cfstring_unresolved") for w in macho_warn_strs):
                coverage_gaps.append("macho_cfstring_unresolved")
            if any(
                w in {"entitlements_der_only", "entitlements_plist_too_large"}
                or w.startswith("entitlements_")
                for w in macho_warn_strs
            ):
                coverage_gaps.append("macho_entitlements_incomplete")
            if any(
                w in {
                    "segment_sections_truncated",
                    "section_cap_reached",
                    "encryption_info_truncated",
                    "load_commands_size_mismatch",
                    "code_signature_out_of_bounds",
                    "code_signature_truncated",
                    "code_signature_not_superblob",
                    "code_signature_blob_count_invalid",
                    "code_signature_cms_too_large",
                }
                or w.startswith((
                    "section_out_of_bounds:",
                    "section_outside_segment:",
                    "segment_out_of_bounds:",
                    "fat_slice_",
                    "load_command_truncated:",
                    "load_command_bad_name_offset:",
                    "code_signature_blob_out_of_bounds:",
                ))
                for w in macho_warn_strs
            ):
                coverage_gaps.append("macho_parse_incomplete")
            warnings.extend(f"macho:{w}" for w in macho_warn_strs[:16])
        has_mapped_segments: bool | None = None
        if macho_dict and not macho_dict.get("omitted"):
            msc = macho_dict.get("mapped_segment_count")
            if type(msc) is int and msc >= 0:
                has_mapped_segments = msc > 0
            elif "segments" in macho_dict and isinstance(macho_dict.get("segments"), list):
                segs_list = cast("list[Any]", macho_dict["segments"])
                has_mapped_segments = any(
                    isinstance(s, dict) and type(s.get("filesize")) is int and s["filesize"] > 0
                    for s in segs_list
                )
            if has_mapped_segments is False:
                coverage_gaps.append("macho_no_mapped_segments")
        if "main_executable_missing" in warnings or "main_executable_unreadable" in warnings or "main_executable_undeclared" in warnings:
            coverage_gaps.append("main_executable_unavailable")
        if "info_plist_missing" in warnings or "info_plist_unreadable" in warnings:
            coverage_gaps.append("info_plist_missing" if "info_plist_missing" in warnings else "info_plist_unreadable")
        if "mobileconfig_cap_reached" in warnings or raw_bundle.get("mobileconfigs_omitted_count"):
            coverage_gaps.append("mobileconfig_cap_reached")
        if "plist_count_cap_reached" in warnings:
            coverage_gaps.append("plist_count_cap_reached")
        if any(w.startswith("plist_strings_truncated:") for w in warnings) or raw_bundle.get("truncated_plist_members"):
            coverage_gaps.append("plist_strings_truncated")
        if any(w.startswith("plist_decode_failed:") for w in warnings) or raw_bundle.get("failed_plist_members"):
            coverage_gaps.append("plist_decode_failed")
        if any(w.startswith("mobileconfig_encrypted_payload:") for w in warnings):
            coverage_gaps.append("mobileconfig_encrypted_payload_content")
        if "unbound_members_outside_app_root" in warnings or raw_bundle.get("unbound_member_count"):
            coverage_gaps.append("unbound_members_outside_app_root")
        if any(w.startswith("mobileprovision_unreadable:") for w in warnings):
            coverage_gaps.append("mobileprovision_unreadable")
        if "directory_enumeration_incomplete" in warnings or raw_bundle.get("directory_enumeration_gaps"):
            coverage_gaps.append("directory_enumeration_incomplete")
        if isinstance(raw_bundle.get("mobileprovision"), dict):
            mp_err = cast("dict[str, Any]", raw_bundle["mobileprovision"]).get("error")
            if mp_err:
                coverage_gaps.append(
                    "mobileprovision_unreadable" if str(mp_err).startswith("unreadable:") else "mobileprovision_parse_failed"
                )
        if raw_bundle.get("mobileconfigs") and isinstance(raw_bundle["mobileconfigs"], dict) and cast("dict[str, Any]", raw_bundle["mobileconfigs"]).get("omitted"):
            coverage_gaps.append("mobileconfigs_omitted")
        exc_count = (
            raw_bundle.get("in_root_excluded_count")
            if "in_root_excluded_count" in raw_bundle
            else raw_bundle.get("digest_excluded_count", 0)
        )
        if isinstance(exc_count, int) and not isinstance(exc_count, bool) and exc_count > 0:
            coverage_gaps.append("directory_members_excluded")
        exc_native = raw_bundle.get("in_root_excluded_native_count", 0)
        if (
            (isinstance(exc_native, int) and not isinstance(exc_native, bool) and exc_native > 0)
            or "directory_native_members_excluded" in warnings
        ):
            coverage_gaps.append("directory_native_members_excluded")

        raw_frameworks = raw_bundle.get("frameworks")
        embedded_fw_count = len(raw_frameworks) if isinstance(raw_frameworks, list) else 0
        raw_plugins = raw_bundle.get("plugins")
        plugin_count = len(raw_plugins) if isinstance(raw_plugins, list) else 0
        bundle_summary: dict[str, Any] = {
            "kind": input_kind,
            "bundle_id": bundle_id,
            "app_name": app_name,
            "version_name": version_name,
            "version_code": version_code,
            "min_os_version": min_os,
            "executable": executable,
            "architectures": architectures,
            "selected_arch": _str(macho_dict.get("selected_arch")),
            "is_encrypted": is_encrypted,
            "provision_type": provision_type,
            "provision_signed": provision_signed,
            "provision_verification": provision_verification,
            "profile_signed": profile_signed,
            "profile_verification": profile_verification,
            "team_id": team_id,
            "profile_team_id": profile_team_id,
            "executable_team_id": exec_team_id,
            "team_name": team_name,
            "provisioned_device_count": dev_count,
            "profile_count": len(all_profiles),
            "webclip_count": webclip_count,
            "mdm_count": mdm_count,
            "custom_ca_count": custom_ca_count,
            "encrypted_dns_count": encrypted_dns_count,
            "ats_arbitrary_loads": ats_arbitrary,
            "url_schemes": url_schemes[:64],
            "associated_domains": assoc_domains[:64],
            "profile_associated_domains": profile_assoc_domains[:64],
            "dylib_count": dylib_count,
            "embedded_framework_count": embedded_fw_count,
            "plugin_count": plugin_count,
            "suspicious_dylibs": suspicious_dylibs[:32],
            "flutter_detected": flutter_detected,
            "hermes_member_count": hermes_count,
            "cdhash": cdhash,
            "entitlements_keys": sorted(ent_keys_set)[:128],
            "coverage_gaps": sorted(set(coverage_gaps)),
            "warnings": warnings[:64],
        }
        if isinstance(has_mapped_segments, bool):
            bundle_summary["has_mapped_segments"] = has_mapped_segments
        exec_sha = raw_bundle.get("main_executable_sha256")
        exec_size = raw_bundle.get("main_executable_size")
        exec_member = raw_bundle.get("main_executable")
        if (
            isinstance(exec_sha, str) and re.fullmatch(r"[0-9a-f]{64}", exec_sha)
            and type(exec_size) is int and exec_size > 0 and isinstance(exec_member, str) and exec_member
        ):
            bundle_summary["main_executable"] = {"member": exec_member, "sha256": exec_sha, "size": exec_size}
        if mp_dict:
            bundle_summary["mobileprovision"] = mp_dict
        if all_profiles:
            bundle_summary["mobileconfigs"] = [
                {"location": loc, **prof, **({"cms_verification": rec} if rec is not None else {})}
                for loc, prof, rec in all_profiles
            ]

        result.endpoints.extend(endpoints)
        result.meta[_META_KEY] = bundle_summary
        return result
