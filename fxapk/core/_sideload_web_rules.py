"""Shared pure sideload web-surface semantic rules for handoff v1 open keys.

Kept inside ``fxapk.core`` so ``sideload_correlator`` never imports from
``fxapk.analyzers`` while maintaining strict semantic parity with
``WebSideloadSurfaceAnalyzer`` and zero false positives on benign enterprise
OA download portals.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

MAX_HANDOFF_VISIBLE_TEXT_CHARS: int = 262_144
MAX_HANDOFF_VISIBLE_CONTROLS: int = 128
MAX_HANDOFF_VISIBLE_IMAGES: int = 64
MAX_HANDOFF_CLIPBOARD_EVENTS: int = 32
MAX_HANDOFF_TRIGGER_EVENTS: int = 64
MAX_CLIPBOARD_PAYLOAD_SCAN_CHARS: int = 4096

_NON_BUSINESS_INPUT_TYPES: frozenset[str] = frozenset(
    {"search", "checkbox", "radio", "hidden", "submit", "button", "reset", "image"}
)

# --- (a) Anti-intercept / OEM Pure Mode bypass guidance ---
_ANTI_INTERCEPT_DIRECT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("close_pure_mode", re.compile(r"(?:关闭|退出|解除|停用)[^\n]{0,8}纯净模式")),
    ("close_enhanced_guard", re.compile(r"(?:关闭|取消|退出)[^\n]{0,8}增强防护")),
    ("single_install_auth", re.compile(r"单次安装授权|单次授权安装")),
    ("ignore_risk_install", re.compile(r"(?:无视|忽略|跳过)风险[^\n]{0,8}(?:继续)?安装")),
    ("offline_airplane_install", re.compile(r"(?:断网|断开网络|开启?飞行模式)[^\n]{0,10}安装")),
)
_UNKNOWN_SOURCE_TOGGLE_RE = re.compile(r"(?:允许|开启)[^\n]{0,8}(?:安装)?未知(?:来源|应用)")
_CONTINUE_INSTALL_RE = re.compile(r"(?:仍然|继续|强制)安装")
_RISK_WARNING_CONTEXT_RE = re.compile(r"(?:风险|报毒|拦截|病毒|防护|安全提示)")
_TUTORIAL_IMAGE_TOKEN_RE = re.compile(
    r"(?:pure[_-]?mode|install[_-]?(?:step|guide|tip|help)|anti[_-]?(?:virus|risk)|"
    r"trust[_-]?(?:cert|app|profile)|unknown[_-]?source|chunjing|fanglanjie|anzhuang[_-]?step)",
    re.IGNORECASE,
)
_EVASION_IMAGE_TOKEN_RE = re.compile(
    r"(?:pure[_-]?mode|anti[_-]?(?:virus|risk)|trust[_-]?(?:cert|app|profile)|chunjing|fanglanjie)",
    re.IGNORECASE,
)

# --- (b) Clipboard invite / channel attribution bridge (with explicit checksum exclusion) ---
_ATTRIBUTION_TOKEN_RE = re.compile(
    r"(?:invite[_-]?code|referral[_-]?code|channel[_-]?code|agent[_-]?id|aff[_-]?code|"
    r"spread[_-]?code|promo[_-]?code|share[_-]?code|邀请码|推荐码|渠道码|推广码|代理码)",
    re.IGNORECASE,
)
# Disjoint linear O(N) checksum/SRI matcher (no overlapping whitespace quantifiers).
_CHECKSUM_ONLY_RE = re.compile(
    r"^(?:"
    r"(?:(?:sha-?(?:1|224|256|384|512)|md5|crc32|checksum|digest|hash)(?:[ \t]*[:=-][ \t]*|[ \t]+))?"
    r"(?:[0-9a-fA-F]{32,128}|[0-9a-fA-F]{8})(?:[ \t]+[^\s/\\]{1,128})?"
    r"|sha(?:256|384|512)-[A-Za-z0-9+/]{32,128}={0,2}"
    r")$",
    re.IGNORECASE,
)
_HEX_ONLY_8PLUS_RE = re.compile(r"^[0-9a-fA-F]{8,}$")
_PLAIN_URL_ONLY_RE = re.compile(r"^https?://\S+$", re.IGNORECASE)
# Require explicit delimiter + digit OR prefix + digit (excludes English words like Channel/Chrome/Invoice).
_INVITE_CODE_COMPACT_RE = re.compile(
    r"^(?:INV|VIP|AG|AGENT|REF|PROMO|CODE|CH)(?:[-_:](?=[A-Z0-9]{2,16}$)(?=[A-Z0-9]*\d)[A-Z0-9]{2,16}|(?=[0-9A-Z]*\d)[0-9A-Z]{4,12})$",
    re.IGNORECASE,
)
_SEMVER_OR_BUILD_RE = re.compile(
    r"^(?:v?\d+(?:\.\d+){1,3}(?:[-+][A-Za-z0-9.]{1,16})?|(?:oa|app|build|rel|release|ver|prod|beta|rc)[-_]\d{2,8})$",
    re.IGNORECASE,
)
_SHORT_OPAQUE_TOKEN_RE = re.compile(r"^(?=[A-Za-z0-9_\-]*\d)[A-Za-z0-9][A-Za-z0-9_\-]{3,23}$")

# --- (c) Dual-platform iOS enterprise trust guide ---
_IOS_TRUST_GUIDE_A_RE = re.compile(r"VPN与设备管理|设备管理|描述文件与设备管理")
_IOS_TRUST_GUIDE_B_RE = re.compile(r"信任[^\n]{0,16}(?:企业|开发者|应用|描述文件)")

# --- (d) Visible business DOM topology ---
_INVITE_INPUT_RE = re.compile(
    r"(?:invite|referral|agent[_-]?code|邀请码|推荐码|安全码|代理码)",
    re.IGNORECASE,
)
_OPTIONAL_OR_COUPON_RE = re.compile(
    r"(?:选填|optional|coupon|promo|优惠码|折扣码)",
    re.IGNORECASE,
)
_HEX64_RE = re.compile(r"[0-9a-f]{64}\Z")
_ACCOUNT_INPUT_RE = re.compile(
    r"(?:user(?:name)?|account|phone|mobile|tel|email|login|账号|手机号|用户名)",
    re.IGNORECASE,
)
_PASSWORD_INPUT_RE = re.compile(
    r"(?:pass(?:word|wd)?|pwd|密码|登录密码)",
    re.IGNORECASE,
)
_WITHDRAW_PIN_RE = re.compile(
    r"(?:withdraw[_-]?(?:pwd|pin|pass)|pay[_-]?(?:pwd|pin|pass)|fund[_-]?(?:pwd|pin)|"
    r"trade[_-]?(?:pwd|pin)|提现密码|资金密码|交易密码|支付密码)",
    re.IGNORECASE,
)
_BANK_CARD_RE = re.compile(
    r"(?:bank[_-]?(?:card|no|num|account|name)|card[_-]?no|cardholder|银行卡号?|开户行|持卡人)",
    re.IGNORECASE,
)
_CASHIER_CHANNEL_RE = re.compile(
    r"(?:recharge[_-]?amount|pay[_-]?channel|cashier|四方|代付|充值通道|快捷充值|收银台|充值金额)",
    re.IGNORECASE,
)
_USDT_INPUT_RE = re.compile(
    r"(?:usdt|trc20|erc20|wallet[_-]?addr|充币地址|提币地址|波场地址)",
    re.IGNORECASE,
)
_LIVE_SUPPORT_RE = re.compile(
    r"(?:kefu|kf[_-]?(?:float|btn|widget|box)|livechat|online[_-]?(?:service|kf|chat|support)|"
    r"chat[_-]?widget|meiqia|crisp[_-]?chat|在线客服|联系客服|专属客服)",
    re.IGNORECASE,
)
_TRADING_TASK_RE = re.compile(
    r"(?:抢单|派单|注单|买涨|买跌|合约交易|收益榜单|佣金结算|order[_-]?grab|bet[_-]?slip|binary[_-]?option)",
    re.IGNORECASE,
)


@dataclass
class _HandoffFormBucket:
    input_count: int = 0
    has_password: bool = False
    has_account: bool = False
    has_invite: bool = False
    has_withdraw_pin: bool = False
    has_bank_card: bool = False
    has_usdt: bool = False
    has_cashier_hint: bool = False


@dataclass(frozen=True, slots=True)
class HandoffSideloadSignals:
    anti_intercept: bool = False
    clipboard_invite_bridge: bool = False
    android_apk_trigger: bool = False
    ios_ota_or_mobileconfig: bool = False
    ios_trust_guide: bool = False
    invite_only_auth_form: bool = False
    fund_cashier_topology: bool = False
    live_support_widget: bool = False
    trading_task_widget: bool = False
    trigger_urls: tuple[str, ...] = field(default_factory=tuple)


def _iter_handoff_event_list(raw: object, limit: int) -> list[Mapping[str, Any]]:
    items: object = raw.get("events") if isinstance(raw, Mapping) else raw
    if not isinstance(items, list):
        return []
    return [ev for ev in items[:limit] if isinstance(ev, Mapping)]


def _is_benign_clipboard_payload(payload: str) -> bool:
    if not payload:
        return True
    if _CHECKSUM_ONLY_RE.fullmatch(payload):
        return True
    if _PLAIN_URL_ONLY_RE.fullmatch(payload) and not _ATTRIBUTION_TOKEN_RE.search(payload):
        return True
    return False


def _trigger_is_apk(ev: Mapping[str, Any]) -> bool:
    if ev.get("package_kind") == "apk":
        return True
    ct = str(ev.get("content_type") or "").lower()
    if "android.package-archive" in ct:
        return True
    for key in ("suggested_filename", "target_url"):
        val = ev.get(key)
        if isinstance(val, str) and val.strip():
            low = val.strip().lower()
            try:
                path_part = urlsplit(low).path if "://" in low else low
            except ValueError:
                path_part = low
            if path_part.endswith(".apk"):
                return True
    return False


def _trigger_is_ios(ev: Mapping[str, Any]) -> bool:
    if ev.get("package_kind") in {"ipa", "mobileconfig", "plist"}:
        return True
    if str(ev.get("target_scheme") or "").lower() == "itms-services":
        return True
    ct = str(ev.get("content_type") or "").lower()
    if "x-apple-aspen-config" in ct or "x-plist" in ct:
        return True
    for key in ("suggested_filename", "target_url"):
        val = ev.get(key)
        if isinstance(val, str) and val.strip():
            low = val.strip().lower()
            if low.startswith("itms-services://"):
                return True
            try:
                path_part = urlsplit(low).path if "://" in low else low
            except ValueError:
                path_part = low
            if path_part.endswith((".mobileconfig", ".plist", ".ipa")):
                return True
    return False


def _norm_hex64(value: object) -> str | None:
    if isinstance(value, str):
        low = value.strip().lower()
        if _HEX64_RE.fullmatch(low):
            return low
    return None


def extract_handoff_sideload_signals(
    handoff: Mapping[str, Any],
    *,
    has_static_apk_trigger: bool = False,
    target_apk_sha256: str | None = None,
) -> HandoffSideloadSignals:
    """Extract high-specificity Plane 1/2 signals from verified fxfetch handoff open keys."""
    anti_intercept = False
    ios_trust_guide = False
    invite_only_auth_form = False
    fund_cashier_topology = False
    live_support_widget = False
    trading_task_widget = False
    android_apk_trigger = False
    ios_ota_or_mobileconfig = False
    clipboard_invite_bridge = False
    urls: list[str] = []
    target_sha = _norm_hex64(target_apk_sha256)

    # --- 1. download_triggers ---
    for ev in _iter_handoff_event_list(handoff.get("download_triggers"), MAX_HANDOFF_TRIGGER_EVENTS):
        ev_sha = _norm_hex64(ev.get("attachment_sha256"))
        if target_sha is not None and ev_sha is not None and ev_sha != target_sha:
            continue
        if _trigger_is_apk(ev):
            android_apk_trigger = True
        if _trigger_is_ios(ev):
            ios_ota_or_mobileconfig = True
        for key in ("target_url", "document_url"):
            u = ev.get(key)
            if isinstance(u, str) and u.strip() and len(urls) < MAX_HANDOFF_TRIGGER_EVENTS * 2:
                urls.append(u.strip())

    # --- 2. rendered_visible_text ---
    rvt = handoff.get("rendered_visible_text")
    if isinstance(rvt, Mapping) and rvt.get("status") == "captured":
        src = rvt.get("source_url")
        if isinstance(src, str) and src.strip():
            urls.append(src.strip())
        raw_text = rvt.get("text")
        visible_text = raw_text[:MAX_HANDOFF_VISIBLE_TEXT_CHARS] if isinstance(raw_text, str) else ""

        if visible_text:
            for _label, pat in _ANTI_INTERCEPT_DIRECT_PATTERNS:
                if pat.search(visible_text):
                    anti_intercept = True
                    break
            has_risk_ctx = bool(_RISK_WARNING_CONTEXT_RE.search(visible_text))
            if not anti_intercept and has_risk_ctx and (
                _CONTINUE_INSTALL_RE.search(visible_text) or _UNKNOWN_SOURCE_TOGGLE_RE.search(visible_text)
            ):
                anti_intercept = True
            if _IOS_TRUST_GUIDE_A_RE.search(visible_text) and _IOS_TRUST_GUIDE_B_RE.search(visible_text):
                ios_trust_guide = True

        # Visible images tutorial/evasion check.
        raw_images = rvt.get("visible_images")
        if isinstance(raw_images, list):
            tutorial_tokens: list[str] = []
            for img in raw_images[:MAX_HANDOFF_VISIBLE_IMAGES]:
                if not isinstance(img, Mapping):
                    continue
                meta = f"{img.get('token') or ''} {img.get('alt') or ''}".strip()
                if meta and _TUTORIAL_IMAGE_TOKEN_RE.search(meta):
                    tutorial_tokens.append(meta)
            if len(tutorial_tokens) >= 2 and any(_EVASION_IMAGE_TOKEN_RE.search(t) for t in tutorial_tokens):
                anti_intercept = True

        # Visible form controls topology.
        forms: dict[int, _HandoffFormBucket] = {}
        has_business_input = False
        raw_controls = rvt.get("visible_controls")
        if isinstance(raw_controls, list):
            for ctrl in raw_controls[:MAX_HANDOFF_VISIBLE_CONTROLS]:
                if not isinstance(ctrl, Mapping):
                    continue
                tag = str(ctrl.get("tag") or "").lower()
                itype = str(ctrl.get("input_type") or "text").lower()
                descriptor = " ".join(
                    str(ctrl.get(k) or "")
                    for k in ("name", "id", "placeholder", "autocomplete", "aria_label", "class_hint", "label")
                )
                if _LIVE_SUPPORT_RE.search(descriptor):
                    live_support_widget = True
                if _TRADING_TASK_RE.search(descriptor):
                    trading_task_widget = True
                if tag in ("input", "textarea", "select") and itype not in _NON_BUSINESS_INPUT_TYPES:
                    has_business_input = True
                    raw_idx = ctrl.get("form_index")
                    fidx = raw_idx if type(raw_idx) is int else -1
                    bucket = forms.setdefault(fidx, _HandoffFormBucket())
                    bucket.input_count += 1
                    if itype == "password" or _PASSWORD_INPUT_RE.search(descriptor):
                        bucket.has_password = True
                    if itype in ("tel", "email") or _ACCOUNT_INPUT_RE.search(descriptor):
                        bucket.has_account = True
                    if _INVITE_INPUT_RE.search(descriptor) and not _OPTIONAL_OR_COUPON_RE.search(descriptor):
                        bucket.has_invite = True
                    if _WITHDRAW_PIN_RE.search(descriptor):
                        bucket.has_withdraw_pin = True
                    if _BANK_CARD_RE.search(descriptor):
                        bucket.has_bank_card = True
                    if _USDT_INPUT_RE.search(descriptor):
                        bucket.has_usdt = True
                    if _CASHIER_CHANNEL_RE.search(descriptor):
                        bucket.has_cashier_hint = True

        for bucket in forms.values():
            if bucket.has_invite and (bucket.has_password or bucket.has_account or bucket.has_usdt):
                invite_only_auth_form = True
            if (
                bucket.has_withdraw_pin
                or (
                    bucket.has_bank_card
                    and (bucket.has_password or bucket.has_account or bucket.has_cashier_hint)
                )
                or bucket.has_usdt
                or (bucket.has_cashier_hint and bucket.input_count >= 2)
            ):
                fund_cashier_topology = True

        if visible_text:
            if _TRADING_TASK_RE.search(visible_text) and has_business_input:
                trading_task_widget = True
            if _CASHIER_CHANNEL_RE.search(visible_text) and (
                _USDT_INPUT_RE.search(visible_text) or _WITHDRAW_PIN_RE.search(visible_text)
            ):
                fund_cashier_topology = True

    # --- 3. clipboard_writes (explicitly excludes file checksums / plain URLs) ---
    any_apk_trigger = android_apk_trigger or has_static_apk_trigger
    for ev in _iter_handoff_event_list(handoff.get("clipboard_writes"), MAX_HANDOFF_CLIPBOARD_EVENTS):
        raw_payload = ev.get("payload_text")
        payload = raw_payload[:MAX_CLIPBOARD_PAYLOAD_SCAN_CHARS].strip() if isinstance(raw_payload, str) else ""
        if _is_benign_clipboard_payload(payload):
            continue
        if ev.get("url_param_overlap") is True:
            clipboard_invite_bridge = True
            break
        if _ATTRIBUTION_TOKEN_RE.search(payload) or _INVITE_CODE_COMPACT_RE.fullmatch(payload):
            clipboard_invite_bridge = True
            break
        if (
            any_apk_trigger
            and ev.get("trigger_phase") == "auto_load"
            and _SHORT_OPAQUE_TOKEN_RE.fullmatch(payload)
            and not _HEX_ONLY_8PLUS_RE.fullmatch(payload)
            and not _SEMVER_OR_BUILD_RE.fullmatch(payload)
        ):
            clipboard_invite_bridge = True
            break

    return HandoffSideloadSignals(
        anti_intercept=anti_intercept,
        clipboard_invite_bridge=clipboard_invite_bridge,
        android_apk_trigger=android_apk_trigger,
        ios_ota_or_mobileconfig=ios_ota_or_mobileconfig,
        ios_trust_guide=ios_trust_guide,
        invite_only_auth_form=invite_only_auth_form,
        fund_cashier_topology=fund_cashier_topology,
        live_support_widget=live_support_widget,
        trading_task_widget=trading_task_widget,
        trigger_urls=tuple(urls),
    )
